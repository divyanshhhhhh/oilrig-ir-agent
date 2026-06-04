/**
 * OilRig IR Agent Dashboard - Frontend JavaScript
 */

// Global state
const state = {
    events: [],
    currentRun: null,
    runs: [],
    stats: {},
    paused: false,
    sseConnected: false,
    techniqueChart: null,
    agentStates: {
        'Ingestion': { status: 'IDLE', model: '-', task: '' },
        'Enrichment': { status: 'IDLE', model: '-', task: '' },
        'Triage': { status: 'IDLE', model: '-', task: '' },
        'Response': { status: 'IDLE', model: '-', task: '' },
        'Reporting': { status: 'IDLE', model: '-', task: '' }
    }
};

// ATT&CK technique colors mapping
const techniqueColors = {
    'initial-access': '#8957e5',
    'execution': '#da3633',
    'persistence': '#d29922',
    'privilege-escalation': '#da3633',
    'defense-evasion': '#58a6ff',
    'credential-access': '#da3633',
    'discovery': '#39c5cf',
    'lateral-movement': '#d29922',
    'collection': '#d29922',
    'exfiltration': '#8957e5',
    'command-and-control': '#2ea043'
};

// Initialize dashboard
async function initDashboard() {
    await loadInitialData();
    initChart();
    connectSSE();
    setupEventListeners();
    updatePipelineDisplay();
}

// Load initial data from API
async function loadInitialData() {
    try {
        const [runsResponse, statsResponse] = await Promise.all([
            fetch('/api/runs'),
            fetch('/api/stats')
        ]);

        state.runs = await runsResponse.json();
        state.stats = await statsResponse.json();

        updateStats();
        updateRunsTable();
        updateTechniqueChart();
    } catch (error) {
        console.error('Failed to load initial data:', error);
    }
}

// Initialize Chart.js
function initChart() {
    const ctx = document.getElementById('technique-chart').getContext('2d');
    state.techniqueChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'Hits',
                data: [],
                backgroundColor: '#238636',
                borderColor: '#2ea043',
                borderWidth: 1
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    beginAtZero: true,
                    grid: { color: '#30363d' },
                    ticks: { color: '#8b949e' }
                },
                y: {
                    grid: { display: false },
                    ticks: { color: '#c9d1d9' }
                }
            }
        }
    });
}

// Connect to SSE endpoint
function connectSSE() {
    const eventSource = new EventSource('/stream');

    eventSource.onopen = () => {
        state.sseConnected = true;
        updateConnectionStatus();
    };

    eventSource.onmessage = (event) => {
        if (event.data === 'ping') return;

        try {
            const data = JSON.parse(event.data);
            handleEvent(data);
        } catch (error) {
            console.error('Failed to parse event:', error);
        }
    };

    eventSource.onerror = () => {
        state.sseConnected = false;
        updateConnectionStatus();
        // Reconnect after 3 seconds
        setTimeout(connectSSE, 3000);
    };
}

// Update connection status indicator
function updateConnectionStatus() {
    const dot = document.getElementById('status-dot');
    const text = document.getElementById('status-text');

    if (state.sseConnected) {
        dot.classList.add('connected');
        text.classList.add('connected');
        text.textContent = 'LIVE';
    } else {
        dot.classList.remove('connected');
        text.classList.remove('connected');
        text.textContent = 'DISCONNECTED';
    }
}

// Handle incoming events
function handleEvent(event) {
    const eventType = event.event_type;
    const data = event.data;
    const timestamp = event.timestamp;

    // Add to events list
    state.events.push(event);
    if (state.events.length > 100) {
        state.events.shift();
    }

    // Update UI
    if (!state.paused) {
        addEventToFeed(event);
    }

    // Update agent states based on event type
    switch (eventType) {
        case 'ALERT_RECEIVED':
            state.currentRun = {
                run_id: data.run_id,
                alert: data,
                startTime: new Date(timestamp),
                techniques: [],
                agents: {}
            };
            resetAgentStates();
            updateCurrentRunDisplay();
            break;

        case 'AGENT_START':
            state.agentStates[data.agent_name] = {
                status: 'ACTIVE',
                model: data.model_used || '-',
                task: data.task_description || ''
            };
            if (state.currentRun) {
                state.currentRun.agents[data.agent_name] = {
                    startTime: new Date(),
                    status: 'ACTIVE'
                };
            }
            updatePipelineDisplay();
            updateCurrentRunDisplay();
            break;

        case 'AGENT_COMPLETE':
            state.agentStates[data.agent_name] = {
                ...state.agentStates[data.agent_name],
                status: 'COMPLETE'
            };
            if (state.currentRun && state.currentRun.agents[data.agent_name]) {
                state.currentRun.agents[data.agent_name].status = 'COMPLETE';
                state.currentRun.agents[data.agent_name].duration = data.duration_seconds;
            }
            updatePipelineDisplay();
            updateCurrentRunDisplay();
            break;

        case 'CONTAINMENT_FIRED':
            if (state.currentRun) {
                state.currentRun.containment = data;
            }
            updateCurrentRunDisplay();
            break;

        case 'PIPELINE_COMPLETE':
            if (state.currentRun) {
                state.currentRun.endTime = new Date(timestamp);
                state.currentRun.techniques = data.techniques_identified || [];
                state.currentRun.containmentTaken = data.containment_taken;
                state.currentRun.actionTaken = data.action_taken;
            }
            // Mark all agents complete
            Object.keys(state.agentStates).forEach(agent => {
                state.agentStates[agent].status = 'COMPLETE';
            });
            updatePipelineDisplay();
            updateCurrentRunDisplay();
            // Re-fetch fresh stats and runs from backend so counters and table update
            loadInitialData();
            break;

        case 'ERROR':
            if (data.agent_name) {
                state.agentStates[data.agent_name] = {
                    ...state.agentStates[data.agent_name],
                    status: 'ERROR'
                };
            }
            updatePipelineDisplay();
            break;
    }
}

// Reset agent states for new run
function resetAgentStates() {
    Object.keys(state.agentStates).forEach(agent => {
        state.agentStates[agent] = { status: 'IDLE', model: '-', task: '' };
    });
    updatePipelineDisplay();
}

// Update pipeline display
function updatePipelineDisplay() {
    const agentMap = {
        'Ingestion': 'agent-ingestion',
        'Enrichment': 'agent-enrichment',
        'Triage': 'agent-triage',
        'Response': 'agent-response',
        'Reporting': 'agent-reporting'
    };

    for (const [agentName, elementId] of Object.entries(agentMap)) {
        const element = document.getElementById(elementId);
        if (!element) continue;

        const agentState = state.agentStates[agentName];

        // Remove status classes
        element.classList.remove('active', 'complete', 'error');

        // Add appropriate status class
        if (agentState.status === 'ACTIVE') {
            element.classList.add('active');
        } else if (agentState.status === 'COMPLETE') {
            element.classList.add('complete');
        } else if (agentState.status === 'ERROR') {
            element.classList.add('error');
        }

        // Update text
        const statusEl = element.querySelector('.agent-status');
        const modelEl = element.querySelector('.agent-model');
        const taskEl = element.querySelector('.agent-task');

        if (statusEl) statusEl.textContent = agentState.status;
        if (modelEl) modelEl.textContent = agentState.model || '-';
        if (taskEl) taskEl.textContent = agentState.task || '';
    }
}

// Add event to feed
function addEventToFeed(event) {
    const feed = document.getElementById('event-feed');
    if (!feed) return;

    const row = document.createElement('div');
    row.className = 'event-row';

    const timestamp = new Date(event.timestamp).toLocaleTimeString('en-US', {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });

    const eventTypeClass = event.event_type.toLowerCase().replace(/_/g, '-');
    const runIdShort = event.data.run_id ? event.data.run_id.substring(0, 8) : '--------';
    const description = buildEventDescription(event);

    row.innerHTML = `
        <span class="event-timestamp">${timestamp}</span>
        <span class="event-badge ${eventTypeClass}">${event.event_type}</span>
        <span class="event-run-id">${runIdShort}</span>
        <span class="event-description">${description}</span>
    `;

    feed.appendChild(row);

    // Keep only last 100 events in DOM
    while (feed.children.length > 100) {
        feed.removeChild(feed.firstChild);
    }

    // Auto-scroll to bottom
    feed.scrollTop = feed.scrollHeight;
}

// Build human-readable event description
function buildEventDescription(event) {
    const data = event.data;
    switch (event.event_type) {
        case 'ALERT_RECEIVED':
            return `Alert from ${data.host || 'unknown'} — Rule ${data.rule_id || 'unknown'} (Severity ${data.severity || 0})`;
        case 'AGENT_START':
            return `${data.agent_name} started — ${data.task_description || ''}`;
        case 'AGENT_THINKING':
            return `${data.agent_name} reasoning...`;
        case 'TOOL_CALL':
            return `${data.agent_name} calling ${data.tool_name}`;
        case 'TOOL_RESULT':
            return `${data.tool_name} ${data.success ? 'succeeded' : 'failed'}`;
        case 'AGENT_COMPLETE': {
            const model = data.model_used ? ` [${data.model_used}]` : '';
            const extra = data.kill_chain_phase ? ` — ${data.kill_chain_phase}` :
                          data.confirmed !== undefined ? ` — confirmed=${data.confirmed} severity=${data.severity_score}` :
                          data.action ? ` — action=${data.action}` : '';
            return `${data.agent_name} complete${model}${extra}`;
        }
        case 'CONTAINMENT_FIRED':
            return `CONTAINMENT: ${data.action || 'unknown'} on ${data.victim_ip || data.host || 'unknown'} (dry_run=${data.dry_run})`;
        case 'PIPELINE_COMPLETE': {
            const techs = (data.techniques_identified || []).slice(0, 3).join(', ');
            const count = (data.techniques_identified || []).length;
            return `Pipeline complete in ${data.total_duration_seconds || 0}s — ${count} technique${count !== 1 ? 's' : ''} ${techs ? '(' + techs + (count > 3 ? '...' : '') + ')' : ''}`;
        }
        case 'ERROR':
            return `Error in ${data.agent_name || 'unknown'}: ${(data.error || 'Unknown').substring(0, 80)}`;
        default:
            return JSON.stringify(data).substring(0, 100);
    }
}

// Update current run display
function updateCurrentRunDisplay() {
    const container = document.getElementById('current-run');
    if (!container) return;

    if (!state.currentRun) {
        container.innerHTML = `
            <div class="awaiting-alert">
                <div class="pulse-animation"></div>
                <p>Awaiting next alert...</p>
            </div>
        `;
        return;
    }

    const run = state.currentRun;
    const containmentStatus = run.containmentTaken ? 'fired' : (run.actionTaken === 'none' ? 'not-required' : 'pending');
    const containmentText = run.containmentTaken ? 'FIRED' : (run.actionTaken === 'none' ? 'NOT REQUIRED' : 'PENDING');

    // Build agent timeline
    let agentTimeline = '';
    const agentOrder = ['Ingestion', 'Enrichment', 'Triage', 'Response', 'Reporting'];
    for (const agent of agentOrder) {
        const agentInfo = run.agents?.[agent];
        if (agentInfo) {
            const status = agentInfo.status === 'COMPLETE' ? '✓' : (agentInfo.status === 'ACTIVE' ? '●' : '○');
            const duration = agentInfo.duration ? `${agentInfo.duration}s` : '';
            agentTimeline += `<div>${status} ${agent} ${duration}</div>`;
        }
    }

    // Build technique badges
    let techniqueBadges = '';
    for (const tech of run.techniques || []) {
        const tactic = getTacticForTechnique(tech);
        techniqueBadges += `<span class="technique-badge ${tactic}">${tech}</span>`;
    }

    container.innerHTML = `
        <div class="run-detail">
            <div class="run-detail-row">
                <div class="run-detail-label">Run ID</div>
                <div class="run-detail-value" style="font-family: monospace;">${run.run_id}</div>
            </div>
            <div class="run-detail-row">
                <div class="run-detail-label">Triggering Alert</div>
                <div class="run-detail-value">
                    Rule ${run.alert?.rule_id || 'unknown'} (Severity ${run.alert?.severity || '?'})<br>
                    Victim: ${run.alert?.host || 'unknown'}
                </div>
            </div>
            <div class="run-detail-row">
                <div class="run-detail-label">ATT&CK Techniques</div>
                <div class="technique-badges">
                    ${techniqueBadges || '<span style="color: var(--text-secondary);">None identified yet...</span>'}
                </div>
            </div>
            <div class="run-detail-row">
                <div class="run-detail-label">Agent Progress</div>
                <div class="run-detail-value" style="font-family: monospace; font-size: 0.8rem;">
                    ${agentTimeline || 'Starting...'}
                </div>
            </div>
            <div class="run-detail-row">
                <div class="run-detail-label">Containment Status</div>
                <div class="run-detail-value">
                    <span class="containment-status ${containmentStatus}">${containmentText}</span>
                </div>
            </div>
        </div>
    `;
}

// Get tactic category for technique (simplified mapping)
function getTacticForTechnique(tech) {
    const techToTactic = {
        'T1053': 'persistence',
        'T1059': 'execution',
        'T1204': 'execution',
        'T1547': 'persistence',
        'T1071': 'command-and-control',
        'T1041': 'exfiltration',
        'T1082': 'discovery',
        'T1087': 'discovery',
        'T1113': 'collection',
        'T1560': 'collection',
        'T1105': 'command-and-control',
        'T1027': 'defense-evasion',
        'T1036': 'defense-evasion',
        'T1056': 'collection',
        'T1070': 'defense-evasion'
    };
    const prefix = tech?.split('.')[0];
    return techToTactic[prefix] || '';
}

// Update stats display
function updateStats() {
    const runsEl = document.getElementById('stat-runs');
    const containmentsEl = document.getElementById('stat-containments');
    const durationEl = document.getElementById('stat-duration');

    if (runsEl) runsEl.textContent = state.stats.total_runs_today || 0;
    if (containmentsEl) containmentsEl.textContent = state.stats.containments_fired_today || 0;
    if (durationEl) durationEl.textContent = (state.stats.avg_pipeline_duration_seconds || 0) + 's';
}

// Update technique chart
function updateTechniqueChart() {
    if (!state.techniqueChart) return;

    const techniques = state.stats.alerts_by_technique || {};
    const sortedTechniques = Object.entries(techniques)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8);

    state.techniqueChart.data.labels = sortedTechniques.map(([tech]) => tech);
    state.techniqueChart.data.datasets[0].data = sortedTechniques.map(([, count]) => count);
    state.techniqueChart.update();
}

// Update runs table
function updateRunsTable() {
    const tbody = document.getElementById('runs-tbody');
    if (!tbody) return;

    tbody.innerHTML = '';

    for (const run of state.runs) {
        const row = document.createElement('tr');
        row.dataset.runId = run.run_id;

        const time = new Date(run.timestamp).toLocaleTimeString('en-US', {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit'
        });

        const runIdShort = run.run_id.substring(0, 8);
        const techniques = run.techniques || [];
        let techBadges = techniques.slice(0, 3).map(t => `<span class="mini-badge">${t}</span>`).join('');
        if (techniques.length > 3) {
            techBadges += `<span class="more-badge">+${techniques.length - 3}</span>`;
        }

        const containmentClass = run.containment_taken ? 'isolated' : 'none';
        const containmentText = run.containment_taken ? 'ISOLATED' : 'NONE';

        row.innerHTML = `
            <td>${time}</td>
            <td class="run-id-cell">${runIdShort}</td>
            <td>${run.host || '-'}</td>
            <td>${run.rule_id || '-'}</td>
            <td class="technique-cell">${techBadges || '<span style="color:var(--text-secondary)">none</span>'}</td>
            <td><span class="containment-badge ${containmentClass}">${containmentText}</span></td>
            <td>${run.duration_seconds || 0}s</td>
        `;

        row.addEventListener('click', () => toggleRunDetails(run.run_id, row));
        tbody.appendChild(row);
    }
}

// Toggle run details expansion
async function toggleRunDetails(runId, row) {
    const existingDetails = row.nextElementSibling;
    if (existingDetails && existingDetails.classList.contains('run-details-row')) {
        existingDetails.remove();
        row.classList.remove('expanded');
        return;
    }

    // Remove any existing expanded rows
    document.querySelectorAll('.run-details-row').forEach(el => el.remove());
    document.querySelectorAll('.runs-table tr.expanded').forEach(el => el.classList.remove('expanded'));

    row.classList.add('expanded');

    // Fetch run details
    try {
        const response = await fetch(`/api/run/${runId}`);
        const data = await response.json();

        const detailsRow = document.createElement('tr');
        detailsRow.className = 'run-details-row expanded';
        detailsRow.innerHTML = `
            <td colspan="7">
                <div class="run-details-content">
                    <h4>Run Timeline</h4>
                    <div class="run-timeline">
                        ${(data.events || []).map(e => `
                            <div class="timeline-item ${e.event_type === 'ERROR' ? 'error' : 'complete'}">
                                <div class="timeline-time">${new Date(e.timestamp).toLocaleTimeString()}</div>
                                <div class="timeline-title">${e.event_type}</div>
                                <div class="timeline-desc">${buildEventDescription(e)}</div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            </td>
        `;

        row.parentNode.insertBefore(detailsRow, row.nextSibling);
    } catch (error) {
        console.error('Failed to load run details:', error);
    }
}

// Setup event listeners
function setupEventListeners() {
    const pauseBtn = document.getElementById('pause-btn');
    if (pauseBtn) {
        pauseBtn.addEventListener('click', () => {
            state.paused = !state.paused;
            pauseBtn.textContent = state.paused ? 'Resume Feed' : 'Pause Feed';
            pauseBtn.classList.toggle('paused', state.paused);
        });
    }
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', initDashboard);
