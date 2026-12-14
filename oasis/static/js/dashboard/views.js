// View rendering functions
DashboardApp.renderCurrentView = function() {
    DashboardApp.debug("Rendering current view...");
    DashboardApp.debug("Reports data:", DashboardApp.reportData.length);
    
    // This function renders the current view based on the view mode
    switch (DashboardApp.currentViewMode) {
        case 'tree-model':
            DashboardApp.renderTreeView('model');
            break;
        case 'tree-vuln':
            DashboardApp.renderTreeView('vulnerability_type');
            break;
        case 'list':
        default:
            DashboardApp.renderListView();
            break;
    }
    
    // Update view mode buttons
    document.querySelectorAll('.view-tab').forEach(tab => {
        if (tab.dataset.mode === DashboardApp.currentViewMode) {
            tab.classList.add('active');
        } else {
            tab.classList.remove('active');
        }
    });
};

DashboardApp.renderTreeView = function(groupBy) {
    DashboardApp.debug("Rendering tree view...");
    const h = DashboardApp._escapeHtml;
    const openReportOnclick = DashboardApp._buildOpenReportOnclick;
    const container = document.getElementById('reports-container');
    
    if (!container) {
        console.error("Reports container not found");
        return;
    }
    
    if (DashboardApp.reportData.length === 0) {
        container.innerHTML = '<div class="no-data">' + DashboardApp._escapeHtml(DashboardApp.t('no_reports_match', 'No reports match your filters. Please adjust your criteria.')) + '</div>';
        return;
    }
    
    // Group reports based on the grouping criterion
    const grouped = {};
    DashboardApp.reportData.forEach(report => {
        const key = report[groupBy];
        if (!grouped[key]) {
          grouped[key] = [];
        }
        grouped[key].push(report);
    });
    
    // Sort keys
    const sortVulnNames = DashboardApp.sortVulnerabilityTypeNames;
    const sortedKeys = groupBy === 'vulnerability_type'
        ? sortVulnNames(Object.keys(grouped))
        : Object.keys(grouped).sort((a, b) => a.localeCompare(b));
    
    let html = '<div class="tree-view">';
    
    // For each group (model or vulnerability type)
    sortedKeys.forEach(key => {
        const reportsInGroup = grouped[key];
        const formattedKey = h(DashboardApp.formatDisplayName(key, groupBy === 'model' ? 'model' : 'vulnerability'));
        
        html += `
            <div class="tree-section">
                <div class="tree-header" onclick="toggleTreeSection(this)">
                    <span class="tree-toggle">▼</span> ${formattedKey} (${reportsInGroup.length})
                    </div>
                <div class="tree-content">
        `;
        
        // For vulnerability-based tree, group by model within each vulnerability type
        if (groupBy === 'vulnerability_type') {
            // Group by model within this vulnerability
            const modelGroups = {};
            reportsInGroup.forEach(report => {
                if (!modelGroups[report.model]) {
                    modelGroups[report.model] = [];
                }
                modelGroups[report.model].push(report);
            });
            
            // Sort models
            const sortedModels = Object.keys(modelGroups).sort();
            
            sortedModels.forEach(model => {
                const reportsForModel = modelGroups[model];
                const formattedModel = h(DashboardApp.formatDisplayName(model, 'model'));
                
                html += `
                    <div class="tree-item">
                        <div class="tree-item-header">
                            <div class="tree-item-title">${formattedModel}</div>
                        </div>
                        <div class="tree-dates-list">
                `;
                
                // Sort reports by date
                reportsForModel.sort((a, b) => new Date(b.date) - new Date(a.date));
                
                // Add date entries
                reportsForModel.forEach(report => {
                    if (!report.date_visible) {
                        return;
                    }
                    html += `
                        <span class="date-tag clickable" 
                            onclick="${openReportOnclick(report.path, report.format)}" 
                            data-model="${h(DashboardApp.modelDataAttrValue(report.model))}" 
                            data-vulnerability="${h(report.vulnerability_type)}">
                            ${DashboardApp.buildDateTagInnerHtml(report)}
                        </span>
                    `;
                });
                
                html += `
                        </div>
                    </div>
                `;
            });
        } 
        // For model-based tree, group by vulnerability within each model
        else if (groupBy === 'model') {
            // Group by vulnerability within this model
            const vulnGroups = {};
            reportsInGroup.forEach(report => {
                if (!vulnGroups[report.vulnerability_type]) {
                    vulnGroups[report.vulnerability_type] = [];
                }
                vulnGroups[report.vulnerability_type].push(report);
            });
            
            // Sort vulnerabilities - put Audit Report first, then Executive Summary
            const sortedVulns = sortVulnNames(Object.keys(vulnGroups));
            
            sortedVulns.forEach(vuln => {
                const reportsForVuln = vulnGroups[vuln];
                const formattedVuln = h(DashboardApp.formatDisplayName(vuln, 'vulnerability'));
                
                html += `
                    <div class="tree-item">
                        <div class="tree-item-header">
                            <div class="tree-item-title">${formattedVuln}</div>
                </div>
                        <div class="tree-dates-list">
                `;
                
                // Sort reports by date
                reportsForVuln.sort((a, b) => new Date(b.date) - new Date(a.date));
                
                // Add date entries
                reportsForVuln.forEach(report => {
                    if (!report.date_visible) {
                        return;
                    }
                    html += `
                        <span class="date-tag clickable" 
                            onclick="${openReportOnclick(report.path, report.format)}" 
                            data-model="${h(DashboardApp.modelDataAttrValue(report.model))}" 
                            data-vulnerability="${h(vuln)}">
                            ${DashboardApp.buildDateTagInnerHtml(report)}
                        </span>
                    `;
                });
                
                html += `
                        </div>
                    </div>
                `;
            });
        }
        
        html += `
                </div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;
};

DashboardApp.renderListView = function() {
    DashboardApp.debug("Rendering list view...");
    const container = document.getElementById('reports-container');
    
    if (!container) {
        console.error("Reports container not found");
        return;
    }
    
    if (DashboardApp.reportData.length === 0) {
        container.innerHTML = '<div class="no-data">' + DashboardApp._escapeHtml(DashboardApp.t('no_reports_match', 'No reports match your filters. Please adjust your criteria.')) + '</div>';
        return;
    }
    
    DashboardApp.renderListViewWithTemplate();
};

DashboardApp.renderListViewWithTemplate = function() {
    DashboardApp.debug("Rendering list view with template...");
    const h = DashboardApp._escapeHtml;
    const jsq = DashboardApp._escapeJsSingleQuote;
    const openReportOnclick = DashboardApp._buildOpenReportOnclick;
    const sortVulnNames = DashboardApp.sortVulnerabilityTypeNames;
    const {modelDataAttrValue} = DashboardApp;
    const buildAuditComparisonTableHtml = function(reports, vulnerabilityType) {
        return DashboardApp.auditComparison.buildTableHtml(reports, vulnerabilityType, {
            h: h,
            formatDisplayName: DashboardApp.formatDisplayName,
            normalizeModelKey: DashboardApp.normalizeModelKey,
            modelDataAttrValue: modelDataAttrValue,
        });
    };
    const container = document.getElementById('reports-container');
    
    // Group by vulnerability type
    const vulnGroups = {};
    DashboardApp.reportData.forEach(report => {
        if (!vulnGroups[report.vulnerability_type]) {
            vulnGroups[report.vulnerability_type] = [];
        }
        vulnGroups[report.vulnerability_type].push(report);
    });
    
    // Sort vulnerability types - Audit Report first, then Executive Summary, then vulnerabilities
    const sortedVulns = sortVulnNames(Object.keys(vulnGroups));
    
    let html = '<div class="report-grid">';
    
    sortedVulns.forEach(vuln => {
        const reportsForVuln = vulnGroups[vuln];
        const formattedVulnEmoji = h(DashboardApp.formatDisplayName(vuln, 'vulnerability'));
        const formattedVuln = h(DashboardApp.formatDisplayName(vuln, 'vulnerability', false));
        
        // Group models for this vulnerability
        const models = [...new Set(reportsForVuln.map(report => report.model))];
        
        // Get report statistics
        const totalFindings = reportsForVuln.reduce(
            (sum, r) => sum + (r.stats?.total_findings ?? r.stats?.total ?? 0),
            0
        );
        const criticalRisk = reportsForVuln.reduce((sum, r) => sum + (r.stats?.critical_risk || 0), 0);
        const highRisk = reportsForVuln.reduce((sum, r) => sum + (r.stats?.high_risk || 0), 0);
        const mediumRisk = reportsForVuln.reduce((sum, r) => sum + (r.stats?.medium_risk || 0), 0);
        const lowRisk = reportsForVuln.reduce((sum, r) => sum + (r.stats?.low_risk || 0), 0);
        
        // Resolve download paths across all report rows (same stem may appear as json, md, sarif, …)
        reportsForVuln.sort((a, b) => new Date(b.date) - new Date(a.date));
        const fh = DashboardApp.formatHelpers;
        const formatPaths = fh && fh.collectFormatPathsFromReports
            ? fh.collectFormatPathsFromReports(reportsForVuln)
            : {};
                
        // Generate models HTML
        let modelsHTML = '';
        models.forEach(model => {
            const formattedModel = h(DashboardApp.formatDisplayName(model, 'model'));
            
            modelsHTML += `
                <span class="model-tag clickable" 
                    onclick="filterDatesByModel(this)" 
                    data-model="${h(model)}">
                    ${formattedModel}
                </span>
            `;
        });
            
        // Generate dates HTML
        let datesHTML = '';
        reportsForVuln.sort((a, b) => new Date(b.date) - new Date(a.date)).forEach(report => {
            // Only show dates for MD reports
            if (report['date_visible']) {
                datesHTML += `
                    <span class="date-tag clickable" 
                        onclick="${openReportOnclick(report.path, report.format)}" 
                        data-model="${h(modelDataAttrValue(report.model))}">
                        ${DashboardApp.buildDateTagInnerHtml(report)}
                    </span>
                `;
            }
        });
            
        // Generate format buttons HTML (order from REPORT_DOWNLOAD_FORMATS: human-readable first)
        let formatButtons = '';
        const fmts = (fh && fh.REPORT_DOWNLOAD_FORMATS) || [];
        fmts.forEach(fmt => {
            const p = formatPaths[fmt];
            if (!p) {
                return;
            }
            const btnLabel = fh && fh.formatDownloadButtonLabel
                ? fh.formatDownloadButtonLabel(fmt)
                : String(fmt).toUpperCase();
            const fmtLower = String(fmt).toLowerCase();
            const titleUnknown = (DashboardApp.FORMAT_DOWNLOAD_LABELS || {})[fmtLower]
                ? ''
                : ` title="${h('Format: ' + fmt)}"`;
            formatButtons += `<button class="btn btn-format"${titleUnknown} onclick="downloadReportFile('${jsq(p)}', '${jsq(fmt)}')">${btnLabel}</button>`;
        });
            
        const auditComparisonTableHTML = vuln === 'Audit Report'
            ? buildAuditComparisonTableHtml(reportsForVuln, vuln)
            : '';
        const datesSelectionBadgeHTML = DashboardApp.modelSelectionBadgeHtml(0);
        const cardClass = vuln === 'Audit Report'
            ? 'report-card report-card--full-row'
            : 'report-card';

        // Use the template and replace placeholders
        let cardHTML = DashboardApp.templates.dashboardCard
            .replace('${cardClass}', cardClass)
            .replace('${formattedVulnTypeEmoji}', formattedVulnEmoji)
            .replace('${formattedVulnType}', formattedVuln)
            .replace('${modelsHTML}', modelsHTML)
            .replace('${datesHTML}', datesHTML)
            .replace('${totalFindings}', totalFindings)
            .replace('${criticalRisk}', criticalRisk)
            .replace('${highRisk}', highRisk)
            .replace('${mediumRisk}', mediumRisk)
            .replace('${lowRisk}', lowRisk)
            .replace('${datesSelectionBadgeHTML}', datesSelectionBadgeHTML)
            .replace('${auditComparisonTableHTML}', auditComparisonTableHTML)
            .replace('${formatButtons}', formatButtons);
        
        html += cardHTML;
    });
    
    html += '</div>';
    container.innerHTML = html;
};

DashboardApp._destroyStatsSeverityChart = function () {
    if (DashboardApp._statsSeverityChart) {
        try {
            DashboardApp._statsSeverityChart.destroy();
        } catch (e) {
            /* ignore */
        }
        DashboardApp._statsSeverityChart = null;
    }
    if (DashboardApp._statsSeverityThemeSyncRaf) {
        window.cancelAnimationFrame(DashboardApp._statsSeverityThemeSyncRaf);
        DashboardApp._statsSeverityThemeSyncRaf = null;
    }
    if (DashboardApp._statsSeverityThemeSyncHandler) {
        document.removeEventListener(DashboardApp.THEME_CHANGE_EVENT, DashboardApp._statsSeverityThemeSyncHandler);
        DashboardApp._statsSeverityThemeSyncHandler = null;
    }
    DashboardApp._statsSeverityThemeSyncBound = false;
};

DashboardApp._applyStatsSeverityChartTheme = function (chart) {
    if (!chart || !chart.options || !chart.options.scales) {
        return;
    }
    const activeTheme = DashboardApp.getCurrentTheme();
    if (chart._oasisAppliedTheme === activeTheme) {
        return;
    }
    const palette = DashboardApp.getDashboardChartThemeColors(activeTheme);
    const xAxis = chart.options.scales.x || {};
    const yAxis = chart.options.scales.y || {};
    xAxis.ticks = xAxis.ticks || {};
    xAxis.grid = xAxis.grid || {};
    yAxis.ticks = yAxis.ticks || {};
    xAxis.ticks.color = palette.text;
    xAxis.grid.color = palette.grid;
    yAxis.ticks.color = palette.text;
    chart.options.scales.x = xAxis;
    chart.options.scales.y = yAxis;
    chart._oasisAppliedTheme = activeTheme;
    chart.update('none');
};

DashboardApp._ensureStatsSeverityChartThemeSync = function () {
    if (DashboardApp._statsSeverityThemeSyncBound) {
        return;
    }
    DashboardApp._statsSeverityThemeSyncHandler = function () {
        if (DashboardApp._statsSeverityThemeSyncRaf) {
            return;
        }
        DashboardApp._statsSeverityThemeSyncRaf = window.requestAnimationFrame(function () {
            DashboardApp._statsSeverityThemeSyncRaf = null;
            DashboardApp._applyStatsSeverityChartTheme(DashboardApp._statsSeverityChart);
        });
    };
    DashboardApp._statsSeverityThemeSyncBound = true;
    document.addEventListener(DashboardApp.THEME_CHANGE_EVENT, DashboardApp._statsSeverityThemeSyncHandler);
};

/** Horizontal bar chart for severity counts (requires Chart.js on ``window``). */
DashboardApp._initStatsSeverityChart = function () {
    DashboardApp._destroyStatsSeverityChart();
    const rs = (DashboardApp.stats && DashboardApp.stats.risk_summary) ? DashboardApp.stats.risk_summary : {};
    const critical = Number(rs.critical != null ? rs.critical : 0) || 0;
    const high = Number(rs.high != null ? rs.high : 0) || 0;
    const medium = Number(rs.medium != null ? rs.medium : 0) || 0;
    const low = Number(rs.low != null ? rs.low : 0) || 0;
    const canvas = document.getElementById('stats-severity-chart');
    if (!canvas || typeof Chart === 'undefined') {
        return;
    }
    const ctx = canvas.getContext('2d');
    if (!ctx) {
        return;
    }
    const palette = DashboardApp.getDashboardChartThemeColors();
    DashboardApp._statsSeverityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: [DashboardApp.t('severity_critical', 'Critical'), DashboardApp.t('severity_high', 'High'), DashboardApp.t('severity_medium', 'Medium'), DashboardApp.t('severity_low', 'Low')],
            datasets: [
                {
                    label: DashboardApp.t('stats_findings', 'Findings'),
                    data: [critical, high, medium, low],
                    backgroundColor: ['#7b1fa2', '#c62828', '#ef6c00', '#2e7d32'],
                    borderWidth: 0,
                    borderRadius: 4,
                    maxBarThickness: 22,
                },
            ],
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        label(item) {
                            const v = item.parsed && typeof item.parsed.x === 'number' ? item.parsed.x : item.raw;
                            return ` ${Number(v)} finding(s)`;
                        },
                    },
                },
            },
            scales: {
                x: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                        color: palette.text,
                    },
                    grid: {
                        display: true,
                        color: palette.grid,
                    },
                },
                y: {
                    ticks: {
                        color: palette.text,
                    },
                    grid: { display: false },
                },
            },
        },
    });
    DashboardApp._ensureStatsSeverityChartThemeSync();
};

DashboardApp.renderStats = function() {
    DashboardApp.debug("Rendering stats...");
    const statsContainer = document.getElementById('stats-container');
    const h = DashboardApp._escapeHtml;
    
    if (!statsContainer) {
        console.error("Stats container not found");
        return;
    }
    
    if (!DashboardApp.hasRenderableStats()) {
        console.error("Stats data not available");
        return;
    }
    const progressCardContent = DashboardApp._progressCardInnerHtml(DashboardApp.buildProgressCardContent());
    const progressCard = progressCardContent
        ? `
            <div class="card progress-card">
                ${progressCardContent}
            </div>
        `
        : '';
    

    const statsHtml = `
        <div class="dashboard-cards">
            <div class="card">
                <div class="card-title">📊 ${DashboardApp._escapeHtml(DashboardApp.t('stats_reports', 'Reports'))}</div>
                <div class="card-value">${DashboardApp.stats.total_reports || 0}</div>
                <div class="card-label">${DashboardApp._escapeHtml(DashboardApp.t('stats_reports_generated', 'Reports generated'))}</div>
            </div>
            <div class="card">
                <div class="card-title">🤖 ${DashboardApp._escapeHtml(DashboardApp.t('stats_models', 'Models'))}</div>
                <div class="card-value">${Object.keys(DashboardApp.stats.models || {}).length}</div>
                <div class="card-label">${DashboardApp._escapeHtml(DashboardApp.t('stats_models_used', 'AI models used'))}</div>
            </div>
            <div class="card">
                <div class="card-title">🛡️ ${DashboardApp._escapeHtml(DashboardApp.t('stats_vuln_types', 'Vulnerability types'))}</div>
                <div class="card-value">${Object.keys(DashboardApp.stats.vulnerabilities || {}).length}</div>
                <div class="card-label">${DashboardApp._escapeHtml(DashboardApp.t('stats_vulns_analyzed', 'Vulnerabilities analyzed'))}</div>
            </div>
            <div class="card risk-summary-card">
                <div class="card-title">📈 ${DashboardApp._escapeHtml(DashboardApp.t('stats_findings_by_severity', 'Findings by severity (LLM)'))}</div>
                <div class="stats-severity-chart-wrap">
                    <canvas id="stats-severity-chart" width="400" height="180" aria-label="${DashboardApp._escapeHtml(DashboardApp.t('stats_severity_chart_aria', 'Findings by severity chart'))}"></canvas>
                </div>
                <div class="stats-severity-badges">
                    <span class="badge badge-critical">🔴 ${DashboardApp.stats.risk_summary.critical != null ? DashboardApp.stats.risk_summary.critical : 0} ${DashboardApp._escapeHtml(DashboardApp.t('severity_critical', 'Critical'))}</span>
                    <span class="badge badge-high">🚨 ${DashboardApp.stats.risk_summary.high || 0} ${DashboardApp._escapeHtml(DashboardApp.t('severity_high', 'High'))}</span>
                    <span class="badge badge-medium">⚠️ ${DashboardApp.stats.risk_summary.medium || 0} ${DashboardApp._escapeHtml(DashboardApp.t('severity_medium', 'Medium'))}</span>
                    <span class="badge badge-low">📌 ${DashboardApp.stats.risk_summary.low || 0} ${DashboardApp._escapeHtml(DashboardApp.t('severity_low', 'Low'))}</span>
                </div>
                <div class="card-label card-label-structured-findings">${DashboardApp._escapeHtml(DashboardApp.t('stats_from_structured', 'From structured findings, not embedding similarity tiers'))}</div>
            </div>
            ${progressCard}
        </div>
    `;
    DashboardApp._appendSanitizedHtml(statsContainer, statsHtml);
    DashboardApp._initStatsSeverityChart();
};

/** Shared status meta (label + badge class) for one progress entry. */
DashboardApp.progressStatusMeta = function (statusKeyRaw, isPartial) {
    const statusKey = String(statusKeyRaw || '').toLowerCase();
    const isAborted = statusKey === 'aborted';
    const isFailed = statusKey === 'failed';
    const isSucceeded = statusKey === 'succeeded';
    const isFinished = statusKey === 'finished' || statusKey === 'complete' || isSucceeded;
    let label;
    if (isAborted) {
        label = DashboardApp.t('scan_status_aborted', 'Aborted');
    } else if (isFailed) {
        label = DashboardApp.t('scan_status_failed', 'Failed');
    } else if (isFinished) {
        label = DashboardApp.t('scan_status_complete', 'Complete');
    } else {
        label = isPartial ? DashboardApp.t('scan_status_in_progress', 'In progress') : DashboardApp.t('scan_status_complete', 'Complete');
    }
    let badgeClass;
    if (isAborted) {
        badgeClass = 'badge-status-aborted';
    } else if (isFailed) {
        badgeClass = 'badge-status-failed';
    } else if (!isFinished && isPartial) {
        badgeClass = 'badge-status-in-progress';
    } else {
        badgeClass = 'badge-status-complete';
    }
    return { label: label, badgeClass: badgeClass, isAborted: isAborted, isFailed: isFailed, isFinished: isFinished };
};

/** Shared tested-vulnerabilities fragment (full builds + in-place updates). */
DashboardApp.progressTestedVulnsInnerHtml = function (entry) {
    const h = DashboardApp._escapeHtml;
    const testedVulnerabilities = Array.isArray(entry.tested_vulnerabilities)
        ? entry.tested_vulnerabilities.filter(Boolean)
        : [];
    return testedVulnerabilities.length > 0
        ? testedVulnerabilities.map(vuln => {
            const emoji = DashboardApp.getVulnerabilityEmoji(String(vuln).toLowerCase().replace(/ /g, '_')).trim() || '🔒';
            return `<span class="progress-vuln-emoji" title="${h(vuln)}">${h(emoji)}</span>`;
        }).join('')
        : '<span class="progress-vuln-empty">' + DashboardApp._escapeHtml(DashboardApp.t('progress_no_vulns_completed', 'No vulnerabilities completed yet')) + '</span>';
};

/** Shared phases fragment (active phase + summary rows) for full builds + in-place updates. */
DashboardApp.progressPhaseRowsInnerHtml = function (entry, isFinished) {
    const h = DashboardApp._escapeHtml;
    const normalizePhaseNumber = DashboardApp.normalizeProgressNumber;
    const phases = Array.isArray(entry.phases) ? entry.phases : [];
    const phaseRowsHtml = phases
        .map((p) => {
            if (!p || typeof p !== 'object') {
                return '';
            }
            const label = String(p.label || p.id || 'Phase');
            const done = normalizePhaseNumber(p.completed);
            const tot = normalizePhaseNumber(p.total);
            if (
                typeof DashboardApp.shouldHideCompletedProgressPhaseRow === 'function' &&
                DashboardApp.shouldHideCompletedProgressPhaseRow(p, isFinished, entry.event_version)
            ) {
                return '';
            }
            const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : 0;
            const st = String(p.status || '').trim();
            const labelWithStatus =
                typeof DashboardApp.htmlProgressPhaseLabelWithStatus === 'function'
                    ? DashboardApp.htmlProgressPhaseLabelWithStatus(h, label, st)
                    : h(label) + (st ? (' · ' + h(st)) : '');
            return `<div class="progress-phase-row"><span class="progress-phase-label">${labelWithStatus}</span><span class="progress-phase-count">${done}/${tot} (${pct}%)</span></div>`;
        })
        .filter(Boolean)
        .join('');

    // Keep scan progress high-level only: detailed vuln/file sub-phases are intentionally hidden.
    const adaptiveHtml = '';

    const activePhaseRaw = String(entry.active_phase || '').trim();
    const activePhaseHtml = activePhaseRaw
        ? `<div class="progress-active-phase">Phase: <code>${h(activePhaseRaw)}</code>${entry.scan_mode ? ` · ${h(String(entry.scan_mode))}` : ''}</div>`
        : '';

    return phaseRowsHtml || adaptiveHtml || activePhaseHtml
        ? `${activePhaseHtml}${phaseRowsHtml}${adaptiveHtml ? `<div class="progress-adaptive-wrap">${adaptiveHtml}</div>` : ''}`
        : '';
};

/** Shared current-vulnerability parts (emoji + text) for full builds + in-place updates. */
DashboardApp.progressCurrentVulnParts = function (entry, meta, hasRun) {
    const currentVulnerabilityRaw = String(entry.current_vulnerability || '').trim();
    const emoji = currentVulnerabilityRaw
        ? (DashboardApp.getVulnerabilityEmoji(currentVulnerabilityRaw.toLowerCase().replace(/ /g, '_')).trim() || '🔒')
        : (meta.isAborted ? '🛑' : meta.isFailed ? '⚠️' : (hasRun ? '⏳' : '📭'));
    const text = currentVulnerabilityRaw
        || (meta.isAborted ? DashboardApp.t('scan_aborted', 'Scan aborted by user') : meta.isFailed ? DashboardApp.t('scan_failed', 'Scan failed') : (hasRun ? DashboardApp.t('scan_waiting', 'Waiting for first vulnerability') : DashboardApp.t('scan_no_active', 'No active scan')));
    return { emoji: emoji, text: text };
};

/** One progress panel body (meta, phases, bar, current vuln, tested, footer). */
DashboardApp.progressPanelBodyHtml = function (entry, opts = {}) {
    const h = DashboardApp._escapeHtml;
    const hasEntryRun = opts.hasRun !== undefined ? opts.hasRun : true;
    const totalVulns = Math.max(0, Number(entry.total_vulnerabilities || 0));
    const completedVulns = Math.max(0, Number(entry.completed_vulnerabilities || 0));
    const progressPct = totalVulns > 0 ? Math.min(100, Math.round((completedVulns / totalVulns) * 100)) : 0;
    const meta = DashboardApp.progressStatusMeta(entry.status, entry.is_partial);
    const currentParts = DashboardApp.progressCurrentVulnParts(entry, meta, hasEntryRun);
    const phasesInner = DashboardApp.progressPhaseRowsInnerHtml(entry, meta.isFinished);
    const phasesSection = phasesInner
        ? `<div class="progress-phases">${phasesInner}</div>`
        : '';

    return `
                <div class="progress-meta">${completedVulns}/${totalVulns} vulnerabilities</div>
                ${phasesSection}
                <div class="progress-track">
                    <div class="progress-fill" style="width: ${progressPct};"></div>
                </div>
                <div class="progress-current-vulnerability">
                    <span class="progress-current-emoji">${h(currentParts.emoji)}</span>
                    <span class="progress-current-text">${h(currentParts.text)}</span>
                </div>
                <div class="progress-tested-vulnerabilities">${DashboardApp.progressTestedVulnsInnerHtml(entry)}</div>
                <div class="progress-footer">
                    <span class="badge ${meta.badgeClass}">${meta.label}</span>
                    <span class="progress-model">${h(String(entry.model || ''))}</span>
                </div>
        `;
};

/**
 * Build the Scan progress card content structure (title, optional per-model tabs,
 * panels). Multi-model runs render ALL panels (hidden attribute) so switching
 * tabs is a pure DOM toggle — no re-render, no chart reset, no flicker.
 */
DashboardApp.buildProgressCardContent = function () {
    const h = DashboardApp._escapeHtml;
    const progress = DashboardApp.progressState || {};
    const hasRun = Boolean(progress.has_progress);
    const modelsProgress = Array.isArray(progress.models_progress)
        ? progress.models_progress.filter((entry) => entry && typeof entry === 'object')
        : [];
    const multiModel = modelsProgress.length > 1;

    if (multiModel) {
        DashboardApp._ensureProgressTabDelegation();
        const overall = (progress.overall && typeof progress.overall === 'object')
            ? progress.overall
            : DashboardApp.computeOverallProgress(modelsProgress);
        const modelsTotal = modelsProgress.length;
        const doneCount = modelsProgress.filter((entry) => entry.state === 'complete').length;
        const currentCount = modelsProgress.filter((entry) => entry.state === 'in_progress').length;
        const pendingCount = modelsTotal - doneCount - currentCount;

        // Auto-follow the model currently scanning; switch back to Overall when the
        // run finishes. A manual tab selection stays until the active model changes.
        const currentEntryIndex = modelsProgress.findIndex((entry) => entry.state === 'in_progress');
        const currentModelName = currentEntryIndex >= 0 ? String(modelsProgress[currentEntryIndex].model || '') : '';
        if (currentModelName !== String(DashboardApp._progressFollowModel || '')) {
            DashboardApp._progressFollowModel = currentModelName;
            DashboardApp._progressSelectedTabIndex = currentEntryIndex >= 0 ? currentEntryIndex + 1 : 0;
        }
        const selectedIndex = Math.min(
            Math.max(0, Number(DashboardApp._progressSelectedTabIndex || 0)),
            modelsTotal
        );

        const overallEntry = {
            model: `Overall · ${modelsTotal} model${modelsTotal > 1 ? 's' : ''}`,
            status: overall.status,
            is_partial: overall.is_partial,
            completed_vulnerabilities: overall.completed_vulnerabilities,
            total_vulnerabilities: overall.total_vulnerabilities,
            current_vulnerability: '',
            tested_vulnerabilities: [],
            phases: [],
            event_version: progress.event_version,
        };
        const overallTab = `<button type="button" class="progress-tab is-overall${selectedIndex === 0 ? ' is-selected' : ''}" data-tab-index="0" title="${h('Overall progress across all models')}">📊 ${h('Overall')} <span class="progress-tab-count">(${doneCount}/${modelsTotal} done)</span></button>`;
        const modelTabs = modelsProgress
            .map((entry, index) => {
                const state = String(entry.state || 'pending');
                const stateClass = state === 'complete' ? 'is-done' : state === 'in_progress' ? 'is-current' : 'is-pending';
                const modelName = String(entry.model || '');
                const emoji = (DashboardApp.getModelEmoji(modelName) || '🤖').trim();
                const label = DashboardApp.formatDisplayName(modelName, 'model', false);
                const suffix = state === 'complete' ? ' ✓' : state === 'in_progress' ? ' ⏳' : '';
                return `<button type="button" class="progress-tab ${stateClass}${selectedIndex === index + 1 ? ' is-selected' : ''}" data-tab-index="${index + 1}" title="${h(modelName)}">${h(emoji)} ${h(label)}${suffix}</button>`;
            })
            .join('');

        const panels = [
            {
                index: 0,
                entry: overallEntry,
                html:
                    `<div class="progress-models-total">${doneCount}/${modelsTotal} model(s) complete · ${currentCount} in progress · ${pendingCount} pending</div>` +
                    DashboardApp.progressPanelBodyHtml(overallEntry, { hasRun: true }),
            },
        ].concat(
            modelsProgress.map((entry, index) => ({
                index: index + 1,
                entry: entry,
                html: DashboardApp.progressPanelBodyHtml(entry, { hasRun: true }),
            }))
        );

        return {
            kind: 'tabs',
            modelsKey: modelsProgress.map((entry) => String(entry.model || '')).join('|'),
            tabsHtml: `${overallTab}${modelTabs}`,
            panels: panels,
            selectedIndex: selectedIndex,
        };
    }

    const totalVulns = Math.max(0, Number(progress.total_vulnerabilities || 0));
    if (totalVulns <= 0) {
        return null;
    }
    return {
        kind: 'single',
        singleHtml: `<div class="card-title">⏱️ Scan progress</div>${DashboardApp.progressPanelBodyHtml(progress, { hasRun: hasRun })}`,
    };
};

/** Card inner markup from structured content (title + tabs + all panels, or single panel). */
DashboardApp._progressCardInnerHtml = function (content) {
    if (!content) {
        return '';
    }
    if (content.kind === 'tabs') {
        return `
                <div class="card-title">⏱️ Scan progress</div>
                <div class="progress-tabs">${content.tabsHtml}</div>
                ${content.panels
                    .map(
                        (panel) =>
                            `<div class="progress-panel" data-panel-index="${panel.index}"${panel.index === content.selectedIndex ? '' : ' hidden'}>${panel.html}</div>`
                    )
                    .join('')}
        `;
    }
    return content.singleHtml;
};

/** Sync the in-place-update cache after any full card render. */
DashboardApp._resetProgressCardCache = function (content) {
    if (!content) {
        DashboardApp._progressCardCache = {};
        return;
    }
    if (content.kind === 'tabs') {
        DashboardApp._progressCardCache = {
            modelsKey: content.modelsKey,
            tabsHtml: content.tabsHtml,
            panelByIndex: content.panels.reduce((acc, panel) => {
                acc[panel.index] = panel.html;
                return acc;
            }, {}),
        };
        return;
    }
    DashboardApp._progressCardCache = { singleHtml: content.singleHtml };
};

/**
 * Patch one panel's known children in place (bar width, counts, current vuln,
 * tested, footer). Returns false when the expected structure is missing — the
 * caller then falls back to a full panel body rebuild.
 */
DashboardApp._updateProgressPanelInPlace = function (panelEl, entry) {
    const meta = DashboardApp.progressStatusMeta(entry.status, entry.is_partial);
    const totalVulns = Math.max(0, Number(entry.total_vulnerabilities || 0));
    const completedVulns = Math.max(0, Number(entry.completed_vulnerabilities || 0));
    const pct = totalVulns > 0 ? Math.min(100, Math.round((completedVulns / totalVulns) * 100)) : 0;
    const fill = panelEl.querySelector('.progress-fill');
    const metaEl = panelEl.querySelector('.progress-meta');
    const currentEmojiEl = panelEl.querySelector('.progress-current-emoji');
    const currentTextEl = panelEl.querySelector('.progress-current-text');
    const testedEl = panelEl.querySelector('.progress-tested-vulnerabilities');
    const badgeEl = panelEl.querySelector('.progress-footer .badge');
    const modelEl = panelEl.querySelector('.progress-model');
    if (!fill || !metaEl || !currentEmojiEl || !currentTextEl || !testedEl || !badgeEl || !modelEl) {
        return false;
    }
    fill.style.width = pct + '%';
    metaEl.textContent = `${completedVulns}/${totalVulns} ` + DashboardApp.t('vulnerabilities_suffix', 'vulnerabilities');
    const currentParts = DashboardApp.progressCurrentVulnParts(entry, meta, true);
    currentEmojiEl.textContent = currentParts.emoji;
    currentTextEl.textContent = currentParts.text;
    const testedInner = DashboardApp.progressTestedVulnsInnerHtml(entry);
    if ((testedEl.dataset.innerDigest || '') !== testedInner) {
        testedEl.dataset.innerDigest = testedInner;
        DashboardApp._appendSanitizedHtml(testedEl, testedInner);
    }
    badgeEl.className = `badge ${meta.badgeClass}`;
    badgeEl.textContent = meta.label;
    modelEl.textContent = String(entry.model || '');
    const phasesEl = panelEl.querySelector('.progress-phases');
    if (phasesEl) {
        const phasesInner = DashboardApp.progressPhaseRowsInnerHtml(entry, meta.isFinished);
        if ((phasesEl.dataset.innerDigest || '') !== phasesInner) {
            phasesEl.dataset.innerDigest = phasesInner;
            if (phasesInner) {
                DashboardApp._appendSanitizedHtml(phasesEl, phasesInner);
            } else {
                phasesEl.textContent = '';
            }
        }
    }
    return true;
};

/**
 * Patch the stats card numbers in place (Reports / Models / Vulnerability types
 * + severity badges) without re-creating the Chart.js canvas. Falls back to a
 * full renderStats() when the cards are not present yet.
 */
DashboardApp.patchStatsCardsInPlace = function () {
    const statsContainer = document.getElementById('stats-container');
    if (!statsContainer || !DashboardApp.hasRenderableStats() || !statsContainer.querySelector('.card-value')) {
        DashboardApp.renderStats();
        return;
    }
    const setCardValue = function (titleText, value) {
        statsContainer.querySelectorAll('.card').forEach((card) => {
            const title = card.querySelector('.card-title');
            if (title && title.textContent.trim() === titleText) {
                const valueEl = card.querySelector('.card-value');
                if (valueEl) {
                    valueEl.textContent = value;
                }
            }
        });
    };
    setCardValue('📊 Reports', DashboardApp.stats.total_reports || 0);
    setCardValue('🤖 Models', Object.keys(DashboardApp.stats.models || {}).length);
    setCardValue('🛡️ Vulnerability types', Object.keys(DashboardApp.stats.vulnerabilities || {}).length);
    const rs = DashboardApp.stats.risk_summary || {};
    const badgeValues = [
        { cls: 'badge-critical', emoji: '🔴', label: 'Critical', value: rs.critical != null ? rs.critical : 0 },
        { cls: 'badge-high', emoji: '🚨', label: 'High', value: rs.high || 0 },
        { cls: 'badge-medium', emoji: '⚠️', label: 'Medium', value: rs.medium || 0 },
        { cls: 'badge-low', emoji: '📌', label: 'Low', value: rs.low || 0 },
    ];
    statsContainer.querySelectorAll('.stats-severity-badges .badge').forEach((badge) => {
        const match = badgeValues.find((item) => badge.classList.contains(item.cls));
        if (match) {
            badge.textContent = `${match.emoji} ${match.value} ${match.label}`;
        }
    });
    const chart = DashboardApp._statsSeverityChart;
    if (chart && chart.data && Array.isArray(chart.data.datasets) && chart.data.datasets.length > 0) {
        chart.data.datasets[0].data = badgeValues.map((item) => Number(item.value) || 0);
        chart.update();
    }
};

/**
 * Update only the Scan progress card — charts and the rest of the stats stay
 * stable. Identical content is skipped entirely, and unchanged fields are
 * patched in place instead of recreating the DOM (no visible refresh).
 */
DashboardApp.renderProgressCard = function () {
    const statsContainer = document.getElementById('stats-container');
    const card = statsContainer ? statsContainer.querySelector('.progress-card') : null;
    const content = DashboardApp.buildProgressCardContent();
    if (!card) {
        if (content && DashboardApp.hasRenderableStats && DashboardApp.hasRenderableStats()) {
            DashboardApp.renderStats();
        }
        return;
    }
    if (!content) {
        card.remove();
        DashboardApp._resetProgressCardCache(null);
        return;
    }
    const cache = DashboardApp._progressCardCache || {};
    if (content.kind === 'single') {
        if (cache.singleHtml !== content.singleHtml) {
            DashboardApp._appendSanitizedHtml(card, DashboardApp._progressCardInnerHtml(content));
            DashboardApp._resetProgressCardCache(content);
        }
        return;
    }
    if (cache.modelsKey !== content.modelsKey) {
        // Model set changed: full inner rebuild (rare, only at run start/transition).
        DashboardApp._appendSanitizedHtml(card, DashboardApp._progressCardInnerHtml(content));
        DashboardApp._resetProgressCardCache(content);
        return;
    }
    // In-place updates for an unchanged model set.
    const tabsEl = card.querySelector('.progress-tabs');
    if (tabsEl && cache.tabsHtml !== content.tabsHtml) {
        DashboardApp._appendSanitizedHtml(tabsEl, content.tabsHtml);
    }
    const cachedPanels = cache.panelByIndex || {};
    content.panels.forEach((panel) => {
        const panelEl = card.querySelector(`.progress-panel[data-panel-index="${panel.index}"]`);
        if (!panelEl) {
            return;
        }
        if (cachedPanels[panel.index] !== panel.html) {
            if (!DashboardApp._updateProgressPanelInPlace(panelEl, panel.entry)) {
                DashboardApp._appendSanitizedHtml(panelEl, panel.html);
            }
        }
        panelEl.hidden = panel.index !== content.selectedIndex;
    });
    card.querySelectorAll('.progress-tab').forEach((tabEl) => {
        tabEl.classList.toggle('is-selected', Number(tabEl.dataset.tabIndex || 0) === content.selectedIndex);
    });
    DashboardApp._resetProgressCardCache(content);
};

/** One-time delegated click handling for the multi-model progress tabs (no re-render). */
DashboardApp._ensureProgressTabDelegation = function () {
    if (DashboardApp._progressTabsDelegated) {
        return;
    }
    const container = document.getElementById('stats-container');
    if (!container) {
        return;
    }
    container.addEventListener('click', function (event) {
        const tab = event.target.closest('.progress-tab');
        if (!tab) {
            return;
        }
        const index = Number(tab.dataset.tabIndex || 0);
        DashboardApp._progressSelectedTabIndex = Number.isFinite(index) ? index : 0;
        container.querySelectorAll('.progress-tab').forEach((tabEl) => {
            tabEl.classList.toggle('is-selected', Number(tabEl.dataset.tabIndex || 0) === DashboardApp._progressSelectedTabIndex);
        });
        container.querySelectorAll('.progress-panel').forEach((panel) => {
            panel.hidden = Number(panel.dataset.panelIndex || 0) !== DashboardApp._progressSelectedTabIndex;
        });
    });
    DashboardApp._progressTabsDelegated = true;
};

DashboardApp.switchView = function(viewMode) {
    DashboardApp.debug("Switching view to:", viewMode);
    // Update active tab
    document.querySelectorAll('.view-tab').forEach(tab => {
        tab.classList.remove('active');
    });
    
    const viewTab = document.getElementById(`view-${viewMode}`);
    if (viewTab) {
        viewTab.classList.add('active');
    }
    
    // Update view mode and render
    DashboardApp.currentViewMode = viewMode;
    DashboardApp.renderCurrentView();
};

DashboardApp.debug("Views module loaded");
