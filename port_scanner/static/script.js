document.addEventListener('DOMContentLoaded', () => {
    const scanButton = document.getElementById('scan-button');
    const statusLog = document.getElementById('status-log');
    const resultsTableBody = document.querySelector('#results-table tbody');
    const scanTypeSelect = document.getElementById('scan-type');
    const customPortsContainer = document.getElementById('custom-ports-container');
    const customPortsInput = document.getElementById('custom-ports');
    const targetIpInput = document.getElementById('target_ip');
    const scanModeSelect = document.getElementById('scan_mode');

    let deviceMap = new Map();

    scanTypeSelect.addEventListener('change', () => {
        customPortsContainer.style.display = scanTypeSelect.value === 'custom' ? 'block' : 'none';
    });

    scanButton.addEventListener('click', async () => {
        scanButton.disabled = true;
        scanButton.textContent = 'Scanning...';
        resultsTableBody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding: 20px;">Initializing scan...</td></tr>';
        statusLog.innerHTML = 'Initializing scan...<br>';
        deviceMap.clear();

        const scanData = {
            scan_type: scanTypeSelect.value,
            ports: customPortsInput.value,
            target_ip: targetIpInput.value,
            scan_mode: scanModeSelect.value
        };

        try {
            const response = await fetch('/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(scanData)
            });

            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const { value, done } = await reader.read();
                if (done) {
                    resetUI();
                    break;
                }
                buffer += decoder.decode(value, { stream: true });
                const messages = buffer.split('\n\n');
                buffer = messages.pop();
                for (const message of messages) {
                    processSSEMessage(message);
                }
            }
        } catch (error) {
            statusLog.innerHTML += `<strong style="color: #e74c3c;">Connection error. Is the backend running?</strong><br>`;
            resetUI();
        }
    });

    function processSSEMessage(message) {
        let eventType = 'message', data = '';
        const lines = message.split('\n');
        for (const line of lines) {
            if (line.startsWith('event: ')) eventType = line.substring(7).trim();
            else if (line.startsWith('data: ')) data = line.substring(6).trim();
        }

        if (!data && eventType !== 'scan_complete') return;

        switch (eventType) {
            case 'devices_discovered':
                const devices = JSON.parse(data);
                resultsTableBody.innerHTML = '';
                if (devices.length === 0) {
                    resultsTableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;">No devices found.</td></tr>';
                    return;
                }
                devices.forEach(device => {
                    device.open_ports = [];
                    deviceMap.set(device.ip, device);
                    addDeviceRow(device);
                });
                break;
            case 'port_found':
                const portInfo = JSON.parse(data);
                const device = deviceMap.get(portInfo.ip);
                if (device) {
                    device.open_ports.push(portInfo);
                    updateDeviceRow(device);
                }
                break;
            case 'scan_complete':
            case 'scan_error':
                statusLog.innerHTML += `<b>${data}</b><br>`;
                break;
            case 'message':
                statusLog.innerHTML += `> ${data}<br>`;
                statusLog.scrollTop = statusLog.scrollHeight;
                break;
        }
    }

    function addDeviceRow(device) {
        const row = document.createElement('tr');
        row.id = `device-${device.ip.replace(/[:.]/g, '-')}`;
        row.innerHTML = `
            <td>${device.ip}</td>
            <td>${device.hostname}</td>
            <td>${device.mac}</td>
            <td>${device.vendor}</td>
            <td class="ports-cell scanning"></td>
        `;
        resultsTableBody.appendChild(row);
    }

    function updateDeviceRow(device) {
        const row = document.getElementById(`device-${device.ip.replace(/[:.]/g, '-')}`);
        if (row) {
            const portsCell = row.querySelector('.ports-cell');
            portsCell.classList.remove('scanning');
            const portList = device.open_ports.map(p => `<li>${p.port} (${p.service})</li>`).join('');
            portsCell.innerHTML = `<ul class="port-list">${portList || 'None found'}</ul>`;
        }
    }

    function resetUI() {
        scanButton.disabled = false;
        scanButton.textContent = 'Start Scan';
        document.querySelectorAll('.ports-cell.scanning').forEach(cell => {
            cell.classList.remove('scanning');
            if (!cell.innerHTML) cell.textContent = 'None';
        });
    }
});
