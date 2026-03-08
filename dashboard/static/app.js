// === Chart.js Configuration === //
// Dark theme defaults
Chart.defaults.color = '#adb5bd';
Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.1)';

// 1. Attack Type Bar Chart
const typeCtx = document.getElementById('typeChart').getContext('2d');
const typeChart = new Chart(typeCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [{
            label: 'Alert Count',
            data: [],
            backgroundColor: 'rgba(54, 162, 235, 0.6)',
            borderColor: 'rgba(54, 162, 235, 1)',
            borderWidth: 1,
            borderRadius: 4
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } }
    }
});

// 2. Timeline Line Chart
const timelineCtx = document.getElementById('timelineChart').getContext('2d');
const timelineChart = new Chart(timelineCtx, {
    type: 'line',
    data: {
        labels: [], // Timestamps
        datasets: [{
            label: 'Alerts',
            data: [],
            borderColor: '#dc3545',
            backgroundColor: 'rgba(220, 53, 69, 0.1)',
            borderWidth: 2,
            fill: true,
            tension: 0.3,
            pointRadius: 0 // Hide points for cleaner line
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
            x: { ticks: { maxTicksLimit: 10 } },
            y: { beginAtZero: true, suggestedMax: 5 }
        }
    }
});

// Timeline aggregation helper variables
let timelineData = {}; // { 'HH:MM': count }


// === UI Update Functions === //

function getSeverityClass(severity) {
    severity = severity.toUpperCase();
    if (severity === 'CRITICAL') return 'border-danger ms-critical';
    if (severity === 'HIGH') return 'border-warning ms-high';
    if (severity === 'MEDIUM') return 'border-info ms-medium';
    return 'border-success ms-low'; // LOW
}

function getSeverityBadge(severity) {
    severity = severity.toUpperCase();
    if (severity === 'CRITICAL') return '<span class="badge bg-danger">CRITICAL</span>';
    if (severity === 'HIGH') return '<span class="badge bg-warning text-dark">HIGH</span>';
    if (severity === 'MEDIUM') return '<span class="badge bg-info text-dark">MED</span>';
    return '<span class="badge bg-success">LOW</span>';
}

function appendAlertToFeed(alert) {
    const feed = document.getElementById('alert-feed');
    const emptyMsg = document.getElementById('feed-empty');
    if (emptyMsg) emptyMsg.style.display = 'none';

    // Format timestamp securely
    let dateStr = "Unknown";
    try {
        const d = new Date(parseFloat(alert.timestamp) * 1000); // Unix to JS MS
        if (isNaN(d.getTime())) {
             dateStr = new Date(alert.timestamp).toLocaleTimeString(); // Fallback string parse
        } else {
             dateStr = d.toLocaleTimeString(); 
        }
    } catch(e) { dateStr = alert.timestamp; }

    const alertCard = document.createElement('div');
    alertCard.className = `alert-card card mb-2 bg-darker border-start border-4 ${getSeverityClass(alert.severity)}`;
    
    // Animate in
    alertCard.style.opacity = '0';
    alertCard.style.transform = 'translateY(-10px)';

    alertCard.innerHTML = `
        <div class="card-body p-2 px-3">
            <div class="d-flex justify-content-between align-items-center mb-1">
                <span class="fw-bold text-light fs-6 overflow-hidden">${alert.type}</span>
                ${getSeverityBadge(alert.severity)}
            </div>
            <div class="d-flex justify-content-between text-muted small mb-1">
                <span>${alert.src_ip} &rarr; ${alert.dst_ip}</span>
                <span>${dateStr}</span>
            </div>
            <div class="small text-secondary fw-lighter text-truncate">
                ${alert.details || 'No additional details provided.'}
            </div>
        </div>
    `;

    // Prepend (add to top)
    if (feed.firstElementChild) {
        feed.insertBefore(alertCard, feed.firstElementChild);
    } else {
        feed.appendChild(alertCard);
    }

    // Trigger animation
    setTimeout(() => {
        alertCard.style.transition = 'all 0.3s ease';
        alertCard.style.opacity = '1';
        alertCard.style.transform = 'translateY(0)';
    }, 10);

    // Keep memory clean, remove old elements if > 100
    if (feed.children.length > 100) {
        feed.removeChild(feed.lastElementChild);
    }
}

function updateCharts(stats) {
    // 1. Update Top Badges
    document.getElementById('stat-total').innerText = stats.total || 0;
    
    if (stats.top_attackers) {
         // Count unique IPs returned
         document.getElementById('stat-attackers').innerText = stats.top_attackers.length;
    }

    // 2. Update Type Bar Chart
    if (stats.by_type) {
        typeChart.data.labels = Object.keys(stats.by_type);
        typeChart.data.datasets[0].data = Object.values(stats.by_type);
        typeChart.update();
    }
}

function trackTimelineRealtime() {
    // A simple approach since storing accurate historical bins in-memory client side is tricky:
    // Every second, we push the current alerts detected in that second to the chart,
    // and slide the window.
    // However, a better way is extracting the historical data from the API first.
}


// === API Fetching === //

async function fetchInitialData() {
    try {
        // Fetch Stats
        const statsRes = await fetch('/api/stats');
        const stats = await statsRes.json();
        updateCharts(stats);

        // Fetch Recent Alerts for Feed
        const recentRes = await fetch('/api/recent');
        const recent = await recentRes.json();
        
        // Render from oldest to newest so newest ends up on top via prepend
        const reversed = recent.reverse();
        reversed.forEach(alert => appendAlertToFeed(alert));
        
    } catch (e) {
        console.error("Error fetching initial data:", e);
    }
}


// === WebSocket Connection === //

let ws;
const wsStatusBadge = document.getElementById('ws-status');

function connectWebSocket() {
    // Assuming WebSocket server is running on port + 1
    const portBase = parseInt(window.location.port) || 8080;
    const wsPort = portBase + 1;
    const wsUrl = `ws://${window.location.hostname}:${wsPort}/ws`;
    
    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        wsStatusBadge.className = 'badge bg-success';
        wsStatusBadge.innerText = 'Live';
    };

    ws.onmessage = (event) => {
        try {
            const alert = JSON.parse(event.data);
            appendAlertToFeed(alert);
            
            // Re-fetch stats to keep charts updated accurately with DB totals
            fetch('/api/stats').then(r => r.json()).then(stats => updateCharts(stats));
            
            // Advance real-time timeline (simple visual ping)
            const timeStr = new Date().toLocaleTimeString('en-US', {hour12:false});
            timelineChart.data.labels.push(timeStr);
            timelineChart.data.datasets[0].data.push(1); // 1 new alert
            
            if (timelineChart.data.labels.length > 60) {
                timelineChart.data.labels.shift();
                timelineChart.data.datasets[0].data.shift();
            }
            timelineChart.update();

        } catch(e) {
            console.error("Error parsing WebSocket message:", e);
        }
    };

    ws.onclose = () => {
        wsStatusBadge.className = 'badge bg-danger';
        wsStatusBadge.innerText = 'Disconnected';
        // Auto-reconnect after 3 seconds
        setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = (err) => {
         console.error("WebSocket Error:", err);
         ws.close(); // Triggers onclose to retry
    };
}


// === Event Listeners === //

document.getElementById('btn-export').addEventListener('click', async () => {
    try {
        const btn = document.getElementById('btn-export');
        btn.innerText = "Exporting...";
        const res = await fetch('/api/export');
        const data = await res.json();
        if (data.status === 'success') {
            btn.innerText = "Exported (Check Server Dir)";
            btn.classList.add('btn-success');
            setTimeout(() => {
                btn.innerText = "Export CSV";
                btn.classList.remove('btn-success');
            }, 3000);
        }
    } catch (e) {
        alert("Export failed!");
    }
});


// === Initialization === //
window.onload = () => {
    fetchInitialData();
    connectWebSocket();
    
    // Pre-fill timeline flatline
    const now = new Date();
    for(let i=60; i>0; i--) {
        const d = new Date(now - i*1000);
        timelineChart.data.labels.push(d.toLocaleTimeString('en-US', {hour12:false}));
        timelineChart.data.datasets[0].data.push(0);
    }
    timelineChart.update();
};