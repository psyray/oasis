import argparse
import hashlib
import json
import math
from pathlib import Path
import pickle
from datetime import datetime
from typing import List, Tuple, Dict, Any, Optional, Union, Callable
from multiprocessing import Pool, cpu_count
from tqdm import tqdm
import re
import ast

# Import configuration
from .config import (
    DEFAULT_ARGS,
    EMBEDDING_FALLBACK_MIN_CHUNK_SIZE,
    EXTRACT_FUNCTIONS,
    SUPPORTED_EXTENSIONS,
)

# Substrings used to detect context-length / token-limit errors from provider messages.
# Kept broad because Ollama, vLLM and LiteLLM word the same failure differently.
_CONTEXT_LENGTH_ERROR_FRAGMENTS = (
    "context length",
    "context window",
    "maximum context length",
    "maximum length",
    "too many tokens",
    "token limit",
    "input length exceeds the context length",
    "input is too long",
)

# Import from other modules
from .backends import create_embed_model_manager, ModelBackend
from .schemas.function_extract import FunctionExtractResponse
from .tools import create_cache_dir, logger, chunk_content, open_file
from pydantic import ValidationError

from .helpers.embedding import EMBEDDING_PROGRESS_MIN_INTERVAL_SEC, EmbeddingProgressThrottle
from .helpers.embedding import resolve_embed_models, resolve_valid_embedding_input_files
from .helpers.embedding import embedding_cache_filename, embedding_cache_globs


class EmbeddingManager:
    def __init__(self, args, ollama_manager: ModelBackend):
        """
        Initialize the embedding manager

        Args:
            args: Arguments
            ollama_manager: Model backend (Ollama or OpenAI-compatible)
        """
        try:
            self.ollama_manager = ollama_manager
            self.ollama_client = self.ollama_manager.get_client()

        except Exception as e:
            logger.error("Failed to initialize Ollama client")
            logger.error("Please make sure Ollama is running and accessible")
            logger.exception(f"Initialization error: {str(e)}")
            raise RuntimeError("Could not connect to Ollama server") from e

        self.input_path = args.input_path
        self.clear_cache = args.clear_cache_embeddings
        self.cache_days = args.cache_days or DEFAULT_ARGS['CACHE_DAYS']
        self.project_name = getattr(args, "project_name", None)
        self.embedding_model = self._resolve_primary_embed_model(getattr(args, "embed_model", None))

        self.embedding_analysis_type = args.embeddings_analyze_type or DEFAULT_ARGS['EMBEDDING_ANALYSIS_TYPE']
        self.analyze_by_function = self.embedding_analysis_type == 'function'
        self.silent = bool(getattr(args, "silent", False))
        
        self.threshold = args.threshold or DEFAULT_ARGS['THRESHOLD']
        self.code_base: Dict = {}
        self.cache_file = None  # Will be set when directory is provided

        # Normalize extensions to a list regardless of input format
        self.supported_extensions = self._normalize_extensions(args.extensions)
        self.chunk_size = args.chunk_size or DEFAULT_ARGS['CHUNK_SIZE']
        self._setup_cache()

    @staticmethod
    def _resolve_primary_embed_model(raw_embed_model: Union[str, List[str], Tuple[str, ...], None]) -> str:
        """
        Resolve the primary embedding model from CLI values.
        """
        _, primary = resolve_embed_models(raw_embed_model)
        return primary

    def _normalize_extensions(self, extensions_arg) -> List[str]:
        """
        Normalize extensions to a list format regardless of input type
        
        Args:
            extensions_arg: Extensions from command line (string or list or None)
            
        Returns:
            List of extension strings without dots
        """
        if not extensions_arg:
            # No extensions provided, use defaults
            return list(SUPPORTED_EXTENSIONS)
        
        # If extensions is already a list, return it
        if isinstance(extensions_arg, list):
            return extensions_arg
            
        # If extensions is a string (comma-separated), split it
        if isinstance(extensions_arg, str):
            return [ext.strip() for ext in extensions_arg.split(',')]
            
        # Fallback - convert whatever we got to list
        return list(extensions_arg)
        
    def _setup_cache(self):
        """
        Set up the embedding manager cache

        Args:
            args: Arguments
        """
        # Create cache directory
        cache_dir = create_cache_dir(self.input_path, project_name=self.project_name)
        path_id = hashlib.sha1(str(self.input_path).encode("utf-8")).hexdigest()[:16]
        self._cache_path_id = path_id
        self.cache_file = cache_dir / embedding_cache_filename(
            path_id, self.embedding_model, self.chunk_size
        )
        logger.debug(f"Cache file: {self.cache_file}")
        
        # Clear cache if requested
        if self.clear_cache:
            self.clear_embeddings_cache()
        
        # Check if cache is valid based on age
        if not self.clear_cache and self.is_cache_valid(self.cache_days):
            self.load_cache()

    def is_valid_file(self, file_path: Path) -> bool:
        """
        Check if file should be analyzed based on extension
        Args:
            file_path: Path to the file
        Returns:
            bool: True if file should be analyzed
        """
        return file_path.suffix.lower()[1:] in self.supported_extensions

    def _build_index_process_args(self, files: List[Path]) -> List[argparse.Namespace]:
        """
        Build multiprocessing arguments for files that need embedding generation.
        """
        return [
            argparse.Namespace(
                input_path=str(file_path),
                embed_model=self.embedding_model,
                chunk_size=self.chunk_size,
                analyze_by_function=self.analyze_by_function,
                ollama_url=getattr(self.ollama_manager, "api_url", None),
                embed_provider=getattr(self.ollama_manager, "provider", None),
                embed_api_base=getattr(self.ollama_manager, "api_base", None),
                embed_api_key=getattr(self.ollama_manager, "api_key", None),
            )
            for file_path in files
            if self.analyze_by_function or str(file_path) not in self.code_base
        ]

    def _store_file_embedding_result(
        self,
        file_path: str,
        content: str,
        embedding: List[float],
    ) -> None:
        """
        Store base file embedding payload when missing from the cache.
        """
        if file_path in self.code_base:
            return
        self.code_base[file_path] = {
            "content": content,
            "embedding": embedding,
            "chunks": chunk_content(content, self.chunk_size),
            "timestamp": datetime.now().isoformat(),
        }

    def _store_function_embedding_results(
        self,
        file_path: str,
        function_embeddings: Optional[Dict[str, Tuple[str, List[float]]]],
    ) -> None:
        """
        Store function-level embeddings generated for a file.
        """
        if not function_embeddings:
            return
        file_entry = self.code_base.setdefault(file_path, {})
        functions_entry = file_entry.setdefault("functions", {})
        for func_id, (func_content, func_embedding) in function_embeddings.items():
            functions_entry[func_id] = {
                "content": func_content,
                "embedding": func_embedding,
                "timestamp": datetime.now().isoformat(),
            }

    def _store_index_result(self, result: Any) -> None:
        """
        Persist one worker result in the code base.
        """
        if not result:
            return
        file_path, content, embedding, is_function_analysis, function_embeddings = result
        self._store_file_embedding_result(file_path, content, embedding)
        if is_function_analysis:
            self._store_function_embedding_results(file_path, function_embeddings)

    def index_code_files(
        self,
        files: List[Path],
        *,
        embedding_progress_hook: Optional[Callable[[int, int], None]] = None,
        embedding_progress_min_interval_sec: float = EMBEDDING_PROGRESS_MIN_INTERVAL_SEC,
    ) -> None:
        """
        Generate embeddings for code files in parallel
        Args:
            files: List of file paths to analyze
            embedding_progress_hook: Optional ``(completed, total)`` callback for progress consumers.
            embedding_progress_min_interval_sec: Minimum seconds between intermediate emissions.
        """
        try:
            # Calculate optimal number of processes
            num_processes = max(1, min(cpu_count(), len(files)))

            # Prepare arguments for parallel processing and filter cached files.
            process_args = self._build_index_process_args(files)
            if not process_args:
                return

            throttle = EmbeddingProgressThrottle()
            total_embed = len(process_args)
            throttle.maybe_emit(
                embedding_progress_hook,
                0,
                total_embed,
                min_interval_sec=embedding_progress_min_interval_sec,
                force=True,
            )

            # Process files in parallel with progress bar
            with Pool(processes=num_processes) as pool:
                with tqdm(
                    total=len(process_args),
                    desc="Generating embeddings",
                    leave=True,
                    disable=self.silent,
                ) as pbar:
                    for result in pool.imap_unordered(process_file_parallel, process_args):
                        self._store_index_result(result)
                        pbar.update(1)
                        throttle.maybe_emit(
                            embedding_progress_hook,
                            int(pbar.n),
                            total_embed,
                            min_interval_sec=embedding_progress_min_interval_sec,
                            force=False,
                        )

            throttle.maybe_emit(
                embedding_progress_hook,
                total_embed,
                total_embed,
                min_interval_sec=embedding_progress_min_interval_sec,
                force=True,
            )

            # Save after batch processing
            self.save_cache()

        except Exception as e:
            logger.exception(f"Error during parallel embedding generation: {str(e)}")

    def process_input_files(
        self,
        args,
        *,
        files_to_analyze: Optional[List[Path]] = None,
        pre_parsed: bool = False,
        embedding_progress_hook: Optional[Callable[[int, int], None]] = None,
        embedding_progress_min_interval_sec: float = EMBEDDING_PROGRESS_MIN_INTERVAL_SEC,
    ):
        """
        Process input files and update embeddings

        Args:
            args: Arguments
            files_to_analyze: Optional pre-resolved file list to avoid reparsing input paths.
            pre_parsed: When ``True``, ``files_to_analyze`` is treated as already normalized
                valid files (skip input parsing + extension filtering).
            embedding_progress_hook: Optional callback ``(completed_files, total_files)`` during embedding pass.
            embedding_progress_min_interval_sec: Throttle interval between intermediate hook calls.
        """
        valid_files = self.prepare_input_files(
            args,
            files_to_analyze=files_to_analyze,
            pre_parsed=pre_parsed,
        )
        if not valid_files:
            logger.error("No valid files to analyze")
            return []

        # Generate embeddings only for new files or functions
        new_files = []
        for file_path in valid_files:
            file_key = str(file_path)

            if self.analyze_by_function:
                # For function analysis, we need to process the file to extract functions
                if file_key not in self.code_base or 'functions' not in self.code_base[file_key]:
                    new_files.append(file_path)
            elif (file_key not in self.code_base or 
                    not isinstance(self.code_base[file_key], dict) or
                    'embedding' not in self.code_base[file_key] or 
                    'chunks' not in self.code_base[file_key] or
                    'timestamp' not in self.code_base[file_key]):
                new_files.append(file_path)

        if new_files:
            logger.info(f"Generating embeddings for {len(new_files)} new files")
            self.index_code_files(
                new_files,
                embedding_progress_hook=embedding_progress_hook,
                embedding_progress_min_interval_sec=embedding_progress_min_interval_sec,
            )
        else:
            logger.debug("All files found in cache with valid structure")

        return valid_files

    def prepare_input_files(
        self,
        args,
        *,
        files_to_analyze: Optional[List[Path]] = None,
        pre_parsed: bool = False,
    ) -> List[Path]:
        """
        Resolve and normalize source files used for embedding generation.

        Returns:
            List of valid files filtered by configured extensions.
        """
        valid_files, total_candidates = self._resolve_valid_input_files(
            args,
            files_to_analyze=files_to_analyze,
            pre_parsed=pre_parsed,
        )
        if valid_files:
            logger.info(
                f"Found {len(valid_files)} files with supported extensions out of "
                f"{total_candidates} total files"
            )
        return valid_files

    def _resolve_valid_input_files(
        self,
        args,
        *,
        files_to_analyze: Optional[List[Path]] = None,
        pre_parsed: bool = False,
    ) -> tuple[List[Path], int]:
        """
        Pure resolver for valid input files.

        Returns:
            Tuple of (valid_files, total_candidate_count).
        """
        valid_files, total_candidates, unsupported_files = resolve_valid_embedding_input_files(
            str(args.input_path),
            self.is_valid_file,
            files_to_analyze=files_to_analyze,
            pre_parsed=pre_parsed,
        )
        for file_path in unsupported_files:
            logger.debug(f"Skipping unsupported file: {file_path}")
        return valid_files, total_candidates

    def normalize_cache_entry(self, entry: Any) -> Dict:
        """
        Normalize a cache entry to ensure it has the correct structure

        Args:
            entry: Cache entry to normalize
        Returns:
            Dict with normalized cache entry
        """
        # Create default values for all required fields
        default = {
            'content': entry if isinstance(entry, str) else '',
            'embedding': [],
            'chunks': [],
            'timestamp': datetime.now().isoformat()
        }

        # If entry is already a dict, update missing fields
        if isinstance(entry, dict):
            # Make a copy to avoid modifying the original
            normalized = entry.copy()

            # Ensure all required fields are present
            for key, default_value in default.items():
                if key not in normalized:
                    normalized[key] = default_value

            # Validate embedding dimension consistency if embedding is present
            if 'embedding' in normalized and isinstance(normalized['embedding'], list):
                if not hasattr(self, 'embedding_dim') or self.embedding_dim is None:
                    self.embedding_dim = len(normalized['embedding'])
                    logger.debug(f"Initialized self.embedding_dim to {self.embedding_dim} based on the first embedding encountered")
                elif len(normalized['embedding']) != self.embedding_dim:
                    logger.error(f"Inconsistent embedding dimension: expected {self.embedding_dim}, got {len(normalized['embedding'])} for entry")

            return normalized

        # If entry is not a dict, return the default
        return default

    def save_cache(self):
        """
        Save embeddings to cache

        Args:
            None
        """
        if not self.cache_file:
            logger.warning("Cache file path not set, cannot save cache")
            return

        try:
            # Normalize all cache entries
            for file_path, data in self.code_base.items():
                self.code_base[file_path] = self.normalize_cache_entry(data)

            with open(self.cache_file, 'wb') as f:
                pickle.dump(self.code_base, f)
            logger.debug(f"Saved {len(self.code_base)} entries to cache")
        except Exception as e:
            logger.exception(f"Error saving cache: {str(e)}")

    def load_cache(self) -> None:
        """
        Load embeddings from cache file

        Args:
            None
        """
        if self.cache_file is None:
            logger.warning("Cache file path not set, cannot load cache")
            self.code_base = {}
            return
        
        try:
            # Ensure cache directory exists
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            
            if not self.cache_file.exists():
                logger.info(f"Creating new cache file {self.cache_file}")
                self.code_base = {}
                self.save_cache()
                return

            with open(self.cache_file, 'rb') as f:
                try:
                    cached_data = pickle.load(f)
                    # Strict check of cache structure
                    if (isinstance(cached_data, dict) and 
                        all(isinstance(v, dict) and 
                            'embedding' in v and 
                            'chunks' in v and 
                            'timestamp' in v 
                            for v in cached_data.values())):
                        self.code_base = cached_data
                        logger.info(f"Loaded {len(self.code_base)} entries from cache")
                        
                        # Filter code_base by supported extensions
                        self.filter_code_base_by_extensions()
                        
                    else:
                        logger.warning("Invalid cache structure, starting fresh")
                        self.code_base = {}
                        self.save_cache()
                except EOFError:
                    logger.error("Cache file is empty or corrupted. Starting with fresh cache.")
                    self.code_base = {}
                    self.save_cache()
        except Exception as e:
            logger.exception(f"Error loading cache: {str(e)}")
            self.code_base = {}
            self.save_cache()

    def clear_embeddings_cache(self) -> None:
        """
        Clear embeddings cache file and memory

        Args:
            None
        """
        try:
            if self.cache_file is None:
                logger.warning("Cache file path not set, cannot clear cache file")
            else:
                legacy_glob, chunked_glob = embedding_cache_globs(
                    getattr(self, "_cache_path_id", ""), self.embedding_model
                )
                cache_dir = self.cache_file.parent
                removed = 0
                for pattern in (legacy_glob, chunked_glob):
                    for path in cache_dir.glob(pattern):
                        path.unlink()
                        removed += 1
                if removed:
                    logger.info(f"Deleted {removed} embedding cache file(s) for {self.embedding_model}")
            
            self.code_base = {}  # Clear memory cache anyway
            logger.debug("Memory cache cleared")
        except Exception as e:
            logger.exception(f"Error clearing cache: {str(e)}")

    def get_embeddings_info(self) -> dict:
        """
        Get information about cached embeddings

        Returns:
            Dictionary containing information about cached embeddings
        """
        info = {
            'total_files': len(self.code_base),
            'files': {}
        }
        
        for file_path in self.code_base:
            file_info = {
                'size': len(self.code_base[file_path]['content']),
                'embedding_dimensions': len(self.code_base[file_path]['embedding'])
            }
            info['files'][file_path] = file_info
            
        return info
    
    def is_cache_valid(self, max_age_days: int = 7) -> bool:
        """
        Check if cache file exists and is not too old

        Args:
            max_age_days: Maximum age of cache in days
        Returns:
            bool: True if cache is valid, False otherwise
        """
        if self.cache_file is None or not self.cache_file.exists():
            return False
            
        # Check cache age
        cache_age = datetime.now() - datetime.fromtimestamp(self.cache_file.stat().st_mtime)
        if cache_age.days > max_age_days:
            return False
            
        # Try to load cache to verify integrity
        try:
            with open(self.cache_file, 'rb') as f:
                cached_data = pickle.load(f)
            return bool(cached_data)  # Return True if cache is not empty
        except Exception as e:
            logger.exception(f"Cache validation failed: {str(e)}")
            return False 

    def filter_code_base_by_extensions(self) -> None:
        """
        Filter code_base to only include files with supported extensions

        Args:
            None
        """
        if not self.code_base:
            return
        
        # Store initial count
        initial_count = len(self.code_base)
        
        # Filter code_base using dictionary comprehension
        self.code_base = {
            file_path: data 
            for file_path, data in self.code_base.items() 
            if self.is_valid_file(Path(file_path))
        }
        
        # Log the filtering results
        filtered_count = initial_count - len(self.code_base)
        if filtered_count > 0:
            logger.info(f"Filtered out {filtered_count} files that don't match the specified extensions") 

    # TODO: This is a temporary function to extract functions from a file based on its extension
    # TODO: We should use the LLM approach to extract functions from a file
    def parse_functions_from_file(self, file_path: str, content: str) -> Dict[str, str]:
        """
        Extract individual functions from a file based on its extension
        
        Args:
            file_path: Path to the source file
            content: File content
            
        Returns:
            Dictionary mapping function identifiers to function content
        """
        extension = file_path.split('.')[-1].lower()
        functions = {}
        
        # First try using LLM approach
        use_llm = True  # Configurable via args
        
        if use_llm:
            functions = self.extract_functions_with_llm(file_path, content)
            
            # If LLM extraction succeeds, return results
            if functions:
                return functions
        
        # Fallback methods if LLM approach fails or is disabled
        if extension == 'py':
            try:
                # Use AST to parse Python code
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        # Get the source code for this function
                        function_code = content[node.lineno-1:node.end_lineno]
                        function_name = node.name
                        functions[f"{file_path}::{function_name}"] = function_code
                        
            except SyntaxError:
                # Fallback to regex for files with syntax errors
                functions = self.extract_functions_with_regex(file_path, content, 'py')
        else:
            # Use regex-based extraction for other languages
            functions = self.extract_functions_with_regex(file_path, content, extension)
            
        # If no functions were extracted, treat the whole file as one unit
        if not functions:
            functions[file_path] = content
            
        return functions

    @staticmethod
    def extract_functions_with_regex(file_path: str, content: str, lang: str) -> Dict[str, str]:
        """
        Extract functions using regex patterns based on language
        
        Args:
            file_path: Path to the source file
            content: File content
            lang: Programming language extension
            
        Returns:
            Dictionary mapping function identifiers to function content
        """
        functions = {}
        
        try:
            # Get appropriate pattern for the language
            pattern = EmbeddingManager.language_patterns(lang)
            
            # Find all function declarations
            matches = list(re.finditer(pattern, content, re.DOTALL))
            
            # Process each match
            for i, match in enumerate(matches):
                func_start = match.start()
                func_name = next((g for g in match.groups() if g), f"anonymous_function_{i}")
                
                # Determine function end boundary
                func_end = EmbeddingManager._find_function_end(content, func_start, lang)
                
                if func_end > func_start:
                    func_id = f"{file_path}::{func_name}"
                    functions[func_id] = content[func_start:func_end].strip()
        
        except Exception as e:
            logger.exception(f"Error extracting functions from {file_path}: {e}")
            # Fallback - use whole file
            functions[file_path] = content
            
        return functions
        
    @staticmethod
    def _find_function_end(content: str, start_pos: int, lang: str) -> int:
        """
        Find the end position of a function based on language syntax
        
        Args:
            content: Source code content
            start_pos: Starting position of the function
            lang: Programming language extension
            
        Returns:
            End position of the function
        """
        # Default to end of content
        if start_pos >= len(content):
            return len(content)

        # Delegate to appropriate handler based on language type
        if lang in {'js', 'ts', 'java', 'c', 'cpp', 'cs', 'php', 'go'}:
            return EmbeddingManager._find_brace_function_end(content, start_pos)
        elif lang in {'py', 'rb'}:
            return EmbeddingManager._find_indentation_function_end(content, start_pos)

        # Fallback for unsupported languages
        return len(content)
        
    @staticmethod
    def _find_brace_function_end(content: str, start_pos: int) -> int:
        """Find end position for languages using braces (C-family, etc.)"""
        brace_level = 0
        in_string = False
        string_char = None
        
        for i in range(start_pos, len(content)):
            char = content[i]
            
            # Handle string boundaries
            if char in ['"', "'"] and (i == 0 or content[i-1] != '\\'):
                if not in_string:
                    in_string, string_char = True, char
                elif char == string_char:
                    in_string = False
            
            # Only count braces outside of strings
            if not in_string:
                if char == '{':
                    brace_level += 1
                elif char == '}':
                    brace_level -= 1
                    if brace_level == 0 and i > start_pos:
                        return i + 1
                        
        return len(content)
        
    @staticmethod
    def _find_indentation_function_end(content: str, start_pos: int) -> int:
        """Find end position for languages using indentation (Python, Ruby)"""
        lines = content[start_pos:].split('\n')
        if len(lines) <= 1:
            return len(content)
            
        # Find indentation of first non-empty line in function body
        body_indent = None
        
        for i, line in enumerate(lines[1:], 1):
            stripped = line.lstrip()
            # Skip empty lines and comments
            if not stripped or stripped.startswith('#'):
                continue
                
            # Calculate indentation of this line
            current_indent = len(line) - len(stripped)
            
            if body_indent is None:
                body_indent = current_indent
            elif current_indent <= body_indent and i > 1:
                # Found a line with same or less indentation - end of function
                line_pos = start_pos + sum(len(li) + 1 for li in lines[:i])
                return min(line_pos, len(content))
        
        return len(content)

    def extract_shell_functions(self, file_path: str, content: str) -> Dict[str, str]:
        """
        Extract functions from shell scripts

        Args:
            file_path: Path to the source file
            content: File content
        """
        functions = {}
        
        # Simple pattern for shell functions
        pattern = r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)\s*{|([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)\s*{'
        
        # Find all matches
        matches = re.finditer(pattern, content, re.MULTILINE)
        
        for match in matches:
            func_start = match.start()
            func_name = match.group(1) or match.group(2)
            
            # Find closing brace at the same level
            brace_level = 0
            func_end = func_start
            
            for i in range(func_start, len(content)):
                if content[i] == '{':
                    brace_level += 1
                elif content[i] == '}':
                    brace_level -= 1
                    if brace_level == 0:
                        func_end = i + 1
                        break
            
            if func_end > func_start:
                functions[f"{file_path}::{func_name}"] = content[func_start:func_end]
        
        return functions 

    @staticmethod
    def language_patterns(lang: str) -> str:
        """
        Return the regex pattern for a given language

        Args:
            lang: Programming language
        """
        # Define regex patterns for different languages
        patterns = {
            # Python - functions and methods
            'py': r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|async\s+def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # JavaScript/TypeScript - various forms of functions
            'js': r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*function\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*function\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\(.*?\)\s*=>|async\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)|([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*:\s*\w+',
            'ts': r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*function\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*function\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\(.*?\)\s*=>|async\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)|([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*:\s*\w+',

            # Java and similar languages
            'java': r'(?:public|private|protected)?\s+(?:static)?\s+(?:final)?\s+(?:\w+(?:<.*?>)?)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*(?:throws\s+\w+(?:\s*,\s*\w+)*)?\s*{',
            'c': r'(?:\w+\s+)+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*{',
            'cpp': r'(?:\w+\s+)+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)(?:\s*const)?\s*(?:noexcept)?\s*{|([a-zA-Z_][a-zA-Z0-9_]*)\s*::\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',
            'cs': r'(?:public|private|protected|internal)?\s+(?:static|virtual|override|abstract)?\s+(?:async)?\s+\w+(?:<.*?>)?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*(?:where\s+\w+(?:\s*,\s*\w+)*)?\s*{',

            # PHP
            'php': r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|public\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|private\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|protected\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Ruby
            'rb': r'def\s+([a-zA-Z_][a-zA-Z0-9_?!]*)|def\s+self\.([a-zA-Z_][a-zA-Z0-9_?!]*)',

            # Go
            'go': r'func\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|func\s+\([^)]+\)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Rust
            'rs': r'fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|impl\s+.*?\{\s*(?:pub\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)',

            # Swift
            'swift': r'func\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|class\s+func\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|static\s+func\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Kotlin
            'kt': r'fun\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|fun\s+[A-Z][a-zA-Z0-9_]*\.\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Shell/Bash
            'sh': r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)|([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*\)',
            'bash': r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)|([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*\)',

            # PowerShell
            'ps1': r'function\s+([a-zA-Z_][a-zA-Z0-9_\-]*)|filter\s+([a-zA-Z_][a-zA-Z0-9_\-]*)',

            # Perl
            'pl': r'sub\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*{|sub\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # R
            'r': r'([a-zA-Z_][a-zA-Z0-9_\.]*)\s*<-\s*function\s*\(|function\s*\(.*?\)\s*{',

            # Scala
            'scala': r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|object\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\{',

            # Groovy
            'groovy': r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|void\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Objective-C
            'm': r'[-+]\s*\([^)]*\)\s*([a-zA-Z_][a-zA-Z0-9_:]*)',

            # Matlab
            'matlab': r'function\s+(?:[^=]*=)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Lua
            'lua': r'function\s+([a-zA-Z_][a-zA-Z0-9_\.]*)\s*\(|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*function\s*\(',

            # Haskell
            'hs': r'([a-zA-Z_][a-zA-Z0-9_\']*)\s*::|([a-zA-Z_][a-zA-Z0-9_\']*)\s*(?:\w+\s+)*=',

            # Dart
            'dart': r'(?:void|[A-Za-z_][A-Za-z0-9_<>]*)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(',

            # Elixir
            'ex': r'def\s+([a-zA-Z_][a-zA-Z0-9_?!]*)\s*\(|defp\s+([a-zA-Z_][a-zA-Z0-9_?!]*)\s*\(',

            # F#
            'fs': r'let\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\w+\s+)*=|let\s+rec\s+([a-zA-Z_][a-zA-Z0-9_]*)'
        }
        return (
            r'(?:function|def)\s+([a-zA-Z_][a-zA-Z0-9_]*)'
            if lang not in patterns
            else patterns[lang]
        )

    def extract_functions_with_llm(self, file_path: str, content: str) -> Dict[str, str]:
        """
        Extract functions from code using a lightweight LLM
        
        Args:
            file_path: Path to the source file
            content: File content
            
        Returns:
            Dictionary mapping function identifiers to function content
        """
        # Determine file extension
        extension = file_path.split('.')[-1].lower()

        # Use a small, fast model for this task
        extraction_model = EXTRACT_FUNCTIONS['MODEL']
        if not self.ollama_manager.ensure_model_available(extraction_model):
            logger.info(f"Function extraction model unavailable for {file_path}; falling back to regex-based extraction")
            return self.extract_functions_with_regex(file_path, content, extension)

        # Make sure we're using a normalized version of the content
        # This ensures the same text is used for LLM analysis and extraction
        normalized_content = content.replace('\r\n', '\n')

        # Create prompt
        schema_hint = json.dumps(FunctionExtractResponse.model_json_schema(), indent=2)
        prompt = f"""
Extract all functions and methods from the following {extension} code.
{EXTRACT_FUNCTIONS['PROMPT']}
Here is the code:
```{extension}
{normalized_content}
```

Respond with JSON only matching this schema (no markdown fences):
{schema_hint}
"""

        try:
            response = self.ollama_manager.chat(
                model=extraction_model,
                messages=[{"role": "user", "content": prompt}],
                format=FunctionExtractResponse.model_json_schema(),
                options={"temperature": 0},
            )
            raw = response.get("message", {}).get("content") if response else None
            if not raw:
                logger.warning(f"No valid response from LLM for function extraction in {file_path}")
                return self.extract_functions_with_regex(file_path, content, extension)

            try:
                parsed = FunctionExtractResponse.model_validate_json(raw)
            except ValidationError as e:
                logger.warning(f"Invalid structured function extract for {file_path}: {e}")
                return self.extract_functions_with_regex(file_path, content, extension)

            if not getattr(parsed, "functions", None):
                logger.info(
                    f"LLM returned no functions for {file_path}; falling back to regex-based extraction"
                )
                return self.extract_functions_with_regex(file_path, content, extension)

            functions: Dict[str, str] = {}
            for func in parsed.functions:
                name = func.name or "anonymous"
                start, end = func.start, func.end
                if start < end <= len(normalized_content):
                    func_content = normalized_content[start:end]
                    if name in func_content:
                        functions[f"{file_path}::{name}"] = func_content
                    else:
                        logger.warning(f"Function extraction mismatch for {name} in {file_path}")
                else:
                    logger.warning(
                        f"Invalid function span ({start}, {end}) for {name} in {file_path}; skipping this function"
                    )

            if functions:
                return functions
            logger.info(
                f"LLM function extraction for {file_path} yielded no valid functions after validation; "
                "falling back to regex-based extraction"
            )
            return self.extract_functions_with_regex(file_path, content, extension)

        except Exception as e:
            logger.exception(f"Error using LLM for function extraction in {file_path}: {str(e)}")
            logger.info(f"Falling back to regex-based extraction for {file_path}")
            return self.extract_functions_with_regex(file_path, content, extension)

    def get_vulnerability_embedding(self, vulnerability: Union[str, Dict]) -> List[float]:
        """
        Get embedding vector for a vulnerability type

        Args:
            vulnerability: Vulnerability type to get embedding for (string or dict)
            
        Returns:
            Embedding vector as list of floats
        """
        try:
            # Build the prompt with our utility method
            prompt = build_vulnerability_embedding_prompt(vulnerability)
            
            response = self.ollama_client.embeddings(model=self.embedding_model, prompt=prompt)
            return response.get('embedding') if response and 'embedding' in response else None
        except Exception as e:
            # Log error with appropriate vulnerability information
            vuln_name = vulnerability['name'] if isinstance(vulnerability, dict) else vulnerability
            logger.exception(f"Failed to get embedding for {vuln_name}: {str(e)}")
            return None

def process_file_parallel(args: tuple) -> Tuple[str, str, List[float], bool, Optional[Dict[str, Tuple[str, List[float]]]]]:
    """
    Process a file in a separate process without creating a full EmbeddingManager
    
    Args:
        args: Arguments for processing
        
    Returns:
        Tuple of (file_path, content, embedding, is_function_analysis, function_embeddings)
    """
    try:
        # Create a new embedding backend for each process
        ollama_manager = create_embed_model_manager(args)

        # Read file content
        if not (content := open_file(args.input_path)):
            logger.warning(f"Empty or unreadable file content for file: {args.input_path}")
            return None
            
        # Extract embeddings based on analysis type
        if args.analyze_by_function:
            # Extract functions
            functions = extract_functions_from_file(args.input_path, content, ollama_manager)
            
            # Generate embeddings for functions
            function_embeddings = {}
            for func_id, func_content in functions.items():
                func_embedding = generate_content_embedding(
                    func_content, 
                    args.embed_model, 
                    args.chunk_size,
                    ollama_manager
                )
                if func_embedding is not None:
                    function_embeddings[func_id] = (func_content, func_embedding)
                    
            # Also generate embedding for entire file
            file_embedding = generate_content_embedding(
                content, 
                args.embed_model, 
                args.chunk_size,
                ollama_manager
            )
            if file_embedding is not None:
                return args.input_path, content, file_embedding, True, function_embeddings
        else:
            # Standard file analysis
            file_embedding = generate_content_embedding(
                content, 
                args.embed_model, 
                args.chunk_size,
                ollama_manager
            )
            if file_embedding is not None:
                return args.input_path, content, file_embedding, False, None
                
    except Exception as e:
        logger.exception(f"Error processing {args.input_path}: {str(e)}")
        
    return None

def build_vulnerability_embedding_prompt(vulnerability: Union[str, Dict]) -> str:
    """
    Build a rich prompt for vulnerability embedding
    
    Args:
        vulnerability: Vulnerability type (string name or complete dict)
        
    Returns:
        Rich prompt string for embedding
    """
    # Handle both string and dictionary inputs
    if isinstance(vulnerability, dict):
        return f"""
        Vulnerability: {vulnerability['name']}
        
        Description: 
        {vulnerability['description']}
        
        Common patterns:
        {' | '.join(vulnerability['patterns'])}
        
        Security impact:
        {vulnerability['impact']}
        
        Mitigation strategies:
        {vulnerability['mitigation']}
        
        Analyze code to identify this vulnerability.
        """
    else:
        # Use the string directly
        return str(vulnerability)


def _is_context_length_error(error: Exception) -> bool:
    """
    Heuristic detection of context-length / token-limit errors.

    Checks several broad fragments so minor upstream wording changes are less likely to
    break detection silently than a single exact phrase.
    """
    message = str(error).lower()
    return any(fragment in message for fragment in _CONTEXT_LENGTH_ERROR_FRAGMENTS)


def _single_embedding(ollama_client: Any, *, model: str, prompt: str) -> Optional[List[float]]:
    response = ollama_client.embeddings(model=model, prompt=prompt)
    return response.get("embedding") if response and "embedding" in response else None


def _normalize_chunk_embedding(
    embedding: Any,
    *,
    model: str,
    expected_dim: Optional[int],
) -> tuple[Optional[List[float]], Optional[int], bool]:
    """
    Validate and normalize one chunk embedding.

    Returns:
        (normalized_embedding, updated_expected_dim, has_dimension_mismatch)
    """
    if not isinstance(embedding, list) or not embedding:
        logger.warning("Skipping malformed embedding chunk for %s: empty or non-list embedding", model)
        return None, expected_dim, False
    if not all(isinstance(value, (int, float)) for value in embedding):
        logger.warning("Skipping malformed embedding chunk for %s: non-numeric embedding values", model)
        return None, expected_dim, False
    numeric_embedding = [float(value) for value in embedding]
    if not all(math.isfinite(value) for value in numeric_embedding):
        logger.warning("Skipping malformed embedding chunk for %s: non-finite embedding values", model)
        return None, expected_dim, False

    if expected_dim is None:
        return numeric_embedding, len(numeric_embedding), False
    if len(numeric_embedding) != expected_dim:
        return None, expected_dim, True
    return numeric_embedding, expected_dim, False


def _aggregate_chunk_embeddings(
    ollama_client: Any,
    *,
    model: str,
    text: str,
    chunk_limit: int,
) -> Optional[List[float]]:
    chunks = chunk_content(text, chunk_limit)
    chunk_embeddings: List[List[float]] = []
    expected_dim: Optional[int] = None
    for chunk in chunks:
        embedding = _single_embedding(ollama_client, model=model, prompt=chunk)
        normalized_embedding, expected_dim, has_mismatch = _normalize_chunk_embedding(
            embedding,
            model=model,
            expected_dim=expected_dim,
        )
        if has_mismatch:
            logger.error(
                "Inconsistent embedding dimensions for %s: expected %s, got %s. Aborting aggregation.",
                model,
                expected_dim,
                len(embedding) if isinstance(embedding, list) else "unknown",
            )
            return None
        if normalized_embedding is None:
            continue
        chunk_embeddings.append(normalized_embedding)
    if not chunk_embeddings:
        return None
    # Aggregate by element-wise mean across chunks.
    return [sum(col) / len(col) for col in zip(*chunk_embeddings)]


def _chunked_embedding_with_context_retry(
    ollama_client: Any,
    *,
    model: str,
    text: str,
    chunk_limit: int,
) -> Optional[List[float]]:
    """
    Aggregate chunk embeddings, halving the chunk limit while the provider reports
    context-length / token-limit errors (character-based chunk sizes can exceed the
    real runtime context, issue #58).

    Single canonical retry path shared by the long-content and short-content flows
    so an oversized chunk degrades to smaller chunks instead of dropping the file
    embedding. Catches broad provider errors on purpose: non-context failures are
    logged and yield ``None``, context errors drive the halving loop.
    """
    current_limit = max(int(chunk_limit), 1)
    while True:
        try:
            return _aggregate_chunk_embeddings(
                ollama_client, model=model, text=text, chunk_limit=current_limit
            )
        except Exception as error:
            if not _is_context_length_error(error):
                logger.exception(f"Error generating embedding: {str(error)}")
                return None
            next_limit = max(EMBEDDING_FALLBACK_MIN_CHUNK_SIZE, int(current_limit * 0.5))
            if next_limit >= current_limit:
                # Already at the floor: shrinking cannot help, surface the failure.
                logger.exception(f"Error generating embedding: {str(error)}")
                return None
            logger.warning(
                "Embedding prompt exceeded context for model %s; retrying with chunk size %s",
                model,
                next_limit,
            )
            current_limit = next_limit


def generate_content_embedding(
    content: str,
    model: str,
    chunk_size: int = DEFAULT_ARGS['CHUNK_SIZE'],
    ollama_manager: ModelBackend = None,
) -> Optional[List[float]]:
    """
    Generate embedding for content.

    Flow:
    - If ``len(content) > chunk_size``, embed only via chunked aggregation (no single-call path).
    - Else try one full-text request first.
    - Both paths share the same context-aware chunked retry: when the provider reports
      a context / token limit, the chunk limit halves and aggregation retries (a
      character-based chunk_size can exceed the real runtime context, issue #58).
      Non-context errors drop the embedding (``None``).

    Args:
        content: Content to embed
        model: Embedding model name
        chunk_size: Maximum size of text chunks for embedding

    Returns:
        Embedding vector as list of floats, aggregated if content was chunked.
        Returns ``None`` when no valid embedding can be produced.
    """
    if ollama_manager is None:
        raise ValueError("ollama_manager must be provided and cannot be None")

    client = ollama_manager.get_client()

    if len(content) > chunk_size:
        return _chunked_embedding_with_context_retry(
            client, model=model, text=content, chunk_limit=chunk_size
        )

    try:
        return _single_embedding(client, model=model, prompt=content)
    except Exception as error:
        if not _is_context_length_error(error):
            logger.exception(f"Error generating embedding: {str(error)}")
            return None

    return _chunked_embedding_with_context_retry(
        client,
        model=model,
        text=content,
        chunk_limit=max(EMBEDDING_FALLBACK_MIN_CHUNK_SIZE, int(chunk_size * 0.5)),
    )

def extract_functions_from_file(file_path: str, content: str, extraction_model: str = EXTRACT_FUNCTIONS['MODEL'], ollama_manager: ModelBackend = None) -> Dict[str, str]:
    """
    Extract functions from file content
    
    Args:
        file_path: Path to source file
        content: File content
        extraction_model: Model to use for extraction
        
    Returns:
        Dictionary mapping function IDs to function content
    """
    if ollama_manager is None:
        raise ValueError("ollama_manager must be provided")

    # Determine file extension
    extension = file_path.split('.')[-1].lower()

    # Make sure we're using a normalized version of the content
    normalized_content = content.replace('\r\n', '\n')

    try:
        # Ensure model is available
        if not ollama_manager.ensure_model_available(extraction_model):
            return _extract_functions_with_regex_fallback(file_path, content, extension)

        schema_hint = json.dumps(FunctionExtractResponse.model_json_schema(), indent=2)
        prompt = f"""
Extract all functions and methods from the following {extension} code.
{EXTRACT_FUNCTIONS['PROMPT']}
Here is the code:
```{extension}
{normalized_content}
```

Respond with JSON only matching this schema (no markdown fences):
{schema_hint}
"""

        response = ollama_manager.chat(
            model=extraction_model,
            messages=[{"role": "user", "content": prompt}],
            format=FunctionExtractResponse.model_json_schema(),
            options={"temperature": 0},
        )
        raw = response.get("message", {}).get("content") if response else None
        if not raw:
            logger.warning(f"No valid response from LLM for function extraction in {file_path}")
            return {}

        parsed = FunctionExtractResponse.model_validate_json(raw)
        out: Dict[str, str] = {}
        for func in parsed.functions:
            start, end = func.start, func.end
            if start < end <= len(normalized_content):
                func_content = normalized_content[start:end]
                name = func.name or "anonymous"
                if name in func_content:
                    out[f"{file_path}::{name}"] = func_content
        return out

    except ValidationError as e:
        logger.warning(f"Structured function extract failed for {file_path}: {e}")
        return _extract_functions_with_regex_fallback(file_path, content, extension)
    except Exception as e:
        logger.exception(f"Error extracting functions from {file_path}: {str(e)}")
        return _extract_functions_with_regex_fallback(file_path, content, extension)


def _extract_functions_with_regex_fallback(file_path: str, content: str, extension: str) -> Dict[str, str]:
    """
    Lightweight shared fallback for function extraction.

    Reuses EmbeddingManager regex extraction behavior.
    """
    try:
        return EmbeddingManager.extract_functions_with_regex(file_path, content, extension)
    except Exception as e:
        logger.exception(f"Regex fallback function extraction failed for {file_path}: {str(e)}")
        return {f"{file_path}::__file_blob__": content} if content else {}
