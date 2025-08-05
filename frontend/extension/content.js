/**
 * QRA-Firewall Browser Extension Content Script
 * Intercepts Web3 transactions and provides real-time protection
 */

class QRAFirewallContent {
    constructor() {
        this.apiUrl = 'https://api.qra-firewall.com';
        this.riskThreshold = 70;
        this.isEnabled = true;
        this.userSettings = {};
        
        this.init();
    }

    async init() {
        try {
            // Load user settings
            await this.loadSettings();
            
            // Setup transaction interception
            this.setupInterceptors();
            
            // Inject quantum-resistant key management
            this.injectQuantumLayer();
            
            console.log('QRA-Firewall: Content script initialized');
        } catch (error) {
            console.error('QRA-Firewall: Initialization error', error);
        }
    }

    async loadSettings() {
        try {
            const result = await chrome.storage.sync.get([
                'qra_enabled',
                'qra_risk_threshold',
                'qra_api_key',
                'qra_user_preferences'
            ]);
            
            this.isEnabled = result.qra_enabled !== false;
            this.riskThreshold = result.qra_risk_threshold || 70;
            this.userSettings = result.qra_user_preferences || {};
            
        } catch (error) {
            console.error('QRA-Firewall: Error loading settings', error);
        }
    }

    setupInterceptors() {
        // Intercept ethereum.request calls
        this.interceptEthereumRequests();
        
        // Intercept Web3.js calls
        this.interceptWeb3Calls();
        
        // Intercept MetaMask specific calls
        this.interceptMetaMaskCalls();
    }

    interceptEthereumRequests() {
        if (typeof window.ethereum !== 'undefined') {
            const originalRequest = window.ethereum.request;
            
            window.ethereum.request = async (args) => {
                if (args.method === 'eth_sendTransaction') {
                    return await this.interceptTransaction(args.params[0]);
                }
                return originalRequest.call(window.ethereum, args);
            };
        }
    }

    interceptWeb3Calls() {
        if (typeof window.Web3 !== 'undefined') {
            const originalSend = window.Web3.prototype.eth.sendTransaction;
            
            window.Web3.prototype.eth.sendTransaction = async (transaction) => {
                return await this.interceptTransaction(transaction);
            };
        }
    }

    interceptMetaMaskCalls() {
        // Intercept MetaMask specific methods
        if (typeof window.ethereum !== 'undefined' && window.ethereum.isMetaMask) {
            const originalSend = window.ethereum.send;
            
            window.ethereum.send = async (payload, callback) => {
                if (payload.method === 'eth_sendTransaction') {
                    const intercepted = await this.interceptTransaction(payload.params[0]);
                    if (callback) {
                        callback(null, { result: intercepted });
                    }
                    return intercepted;
                }
                return originalSend.call(window.ethereum, payload, callback);
            };
        }
    }

    async interceptTransaction(transaction) {
        try {
            if (!this.isEnabled) {
                return this.proceedWithTransaction(transaction);
            }

            console.log('QRA-Firewall: Intercepting transaction', transaction);

            // Analyze transaction risk
            const riskAnalysis = await this.analyzeTransaction(transaction);
            
            // Check if transaction should be blocked
            if (riskAnalysis.risk_score > this.riskThreshold) {
                const approved = await this.showRiskWarning(riskAnalysis, transaction);
                if (!approved) {
                    throw new Error('Transaction blocked by QRA-Firewall');
                }
            }

            // Apply quantum-resistant signing if enabled
            if (this.userSettings.quantum_signing) {
                transaction = await this.applyQuantumSigning(transaction);
            }

            // Proceed with transaction
            return await this.proceedWithTransaction(transaction);

        } catch (error) {
            console.error('QRA-Firewall: Transaction interception error', error);
            throw error;
        }
    }

    async analyzeTransaction(transaction) {
        try {
            const response = await fetch(`${this.apiUrl}/analyze`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${this.userSettings.api_key}`
                },
                body: JSON.stringify({
                    transaction: transaction,
                    chain_id: await this.getCurrentChainId(),
                    user_address: await this.getCurrentAddress()
                })
            });

            if (!response.ok) {
                throw new Error(`Analysis failed: ${response.statusText}`);
            }

            return await response.json();

        } catch (error) {
            console.error('QRA-Firewall: Analysis error', error);
            return {
                risk_score: 50,
                confidence: 0,
                risk_factors: ['Analysis failed'],
                recommendations: ['Unable to analyze transaction'],
                threat_level: 'UNKNOWN'
            };
        }
    }

    async showRiskWarning(riskAnalysis, transaction) {
        return new Promise((resolve) => {
            // Create warning modal
            const modal = document.createElement('div');
            modal.id = 'qra-warning-modal';
            modal.innerHTML = this.createWarningModalHTML(riskAnalysis, transaction);
            
            // Add styles
            modal.style.cssText = `
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background: rgba(0, 0, 0, 0.8);
                z-index: 999999;
                display: flex;
                align-items: center;
                justify-content: center;
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            `;

            // Add event listeners
            modal.querySelector('#qra-proceed').addEventListener('click', () => {
                document.body.removeChild(modal);
                resolve(true);
            });

            modal.querySelector('#qra-cancel').addEventListener('click', () => {
                document.body.removeChild(modal);
                resolve(false);
            });

            // Add to page
            document.body.appendChild(modal);
        });
    }

    createWarningModalHTML(riskAnalysis, transaction) {
        const riskColor = riskAnalysis.risk_score > 80 ? '#ff4444' : 
                         riskAnalysis.risk_score > 60 ? '#ff8800' : '#ffcc00';
        
        return `
            <div style="
                background: white;
                border-radius: 12px;
                padding: 24px;
                max-width: 500px;
                width: 90%;
                box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
            ">
                <div style="text-align: center; margin-bottom: 20px;">
                    <div style="
                        width: 60px;
                        height: 60px;
                        border-radius: 50%;
                        background: ${riskColor};
                        margin: 0 auto 16px;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        font-size: 24px;
                        color: white;
                    ">
                        ⚠️
                    </div>
                    <h2 style="margin: 0; color: #333; font-size: 24px;">
                        High Risk Transaction Detected
                    </h2>
                </div>

                <div style="margin-bottom: 20px;">
                    <div style="
                        background: #f8f9fa;
                        border-radius: 8px;
                        padding: 16px;
                        margin-bottom: 16px;
                    ">
                        <div style="display: flex; justify-content: space-between; margin-bottom: 8px;">
                            <span style="font-weight: 600;">Risk Score:</span>
                            <span style="color: ${riskColor}; font-weight: bold;">
                                ${riskAnalysis.risk_score}/100
                            </span>
                        </div>
                        <div style="display: flex; justify-content: space-between;">
                            <span style="font-weight: 600;">Threat Level:</span>
                            <span style="color: ${riskColor}; font-weight: bold;">
                                ${riskAnalysis.threat_level}
                            </span>
                        </div>
                    </div>

                    <div style="margin-bottom: 16px;">
                        <h4 style="margin: 0 0 8px 0; color: #333;">Risk Factors:</h4>
                        <ul style="margin: 0; padding-left: 20px; color: #666;">
                            ${riskAnalysis.risk_factors.map(factor => `<li>${factor}</li>`).join('')}
                        </ul>
                    </div>

                    <div style="margin-bottom: 20px;">
                        <h4 style="margin: 0 0 8px 0; color: #333;">Recommendations:</h4>
                        <ul style="margin: 0; padding-left: 20px; color: #666;">
                            ${riskAnalysis.recommendations.map(rec => `<li>${rec}</li>`).join('')}
                        </ul>
                    </div>

                    <div style="
                        background: #e3f2fd;
                        border-radius: 8px;
                        padding: 12px;
                        font-size: 14px;
                        color: #1976d2;
                    ">
                        <strong>Transaction Details:</strong><br>
                        To: ${transaction.to || 'N/A'}<br>
                        Value: ${this.formatValue(transaction.value)}<br>
                        Data: ${transaction.data ? transaction.data.substring(0, 20) + '...' : 'N/A'}
                    </div>
                </div>

                <div style="display: flex; gap: 12px;">
                    <button id="qra-cancel" style="
                        flex: 1;
                        padding: 12px;
                        border: 2px solid #ddd;
                        border-radius: 8px;
                        background: white;
                        color: #666;
                        font-weight: 600;
                        cursor: pointer;
                        transition: all 0.2s;
                    " onmouseover="this.style.borderColor='#999'" onmouseout="this.style.borderColor='#ddd'">
                        Cancel Transaction
                    </button>
                    <button id="qra-proceed" style="
                        flex: 1;
                        padding: 12px;
                        border: none;
                        border-radius: 8px;
                        background: ${riskColor};
                        color: white;
                        font-weight: 600;
                        cursor: pointer;
                        transition: all 0.2s;
                    " onmouseover="this.style.opacity='0.8'" onmouseout="this.style.opacity='1'">
                        Proceed Anyway
                    </button>
                </div>
            </div>
        `;
    }

    async applyQuantumSigning(transaction) {
        try {
            // Load quantum-resistant key manager
            const quantumManager = await this.loadQuantumManager();
            
            // Sign transaction with hybrid signature
            const signature = await quantumManager.signHybrid(
                'wallet_key',
                JSON.stringify(transaction)
            );
            
            // Add quantum signature to transaction
            transaction.quantumSignature = signature;
            
            return transaction;
        } catch (error) {
            console.error('QRA-Firewall: Quantum signing error', error);
            return transaction;
        }
    }

    async loadQuantumManager() {
        // Load WebAssembly quantum key manager
        // In production, would load compiled WASM module
        return {
            signHybrid: async (keyId, message) => {
                // Simplified quantum signing for demo
                return btoa(message); // Base64 encode for demo
            }
        };
    }

    async proceedWithTransaction(transaction) {
        // Call original transaction method
        if (typeof window.ethereum !== 'undefined') {
            return await window.ethereum.request({
                method: 'eth_sendTransaction',
                params: [transaction]
            });
        }
        
        throw new Error('No Web3 provider available');
    }

    async getCurrentChainId() {
        try {
            if (typeof window.ethereum !== 'undefined') {
                return await window.ethereum.request({ method: 'eth_chainId' });
            }
            return '0x1'; // Default to Ethereum mainnet
        } catch (error) {
            return '0x1';
        }
    }

    async getCurrentAddress() {
        try {
            if (typeof window.ethereum !== 'undefined') {
                const accounts = await window.ethereum.request({ method: 'eth_accounts' });
                return accounts[0] || null;
            }
            return null;
        } catch (error) {
            return null;
        }
    }

    formatValue(value) {
        if (!value) return '0 ETH';
        
        const ethValue = parseInt(value, 16) / Math.pow(10, 18);
        return `${ethValue.toFixed(6)} ETH`;
    }

    injectQuantumLayer() {
        // Inject quantum-resistant key management script
        const script = document.createElement('script');
        script.src = chrome.runtime.getURL('injected.js');
        script.onload = () => script.remove();
        (document.head || document.documentElement).appendChild(script);
    }
}

// Initialize QRA-Firewall when DOM is ready
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        new QRAFirewallContent();
    });
} else {
    new QRAFirewallContent();
}

// Listen for messages from background script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'QRA_ANALYSIS_RESULT') {
        console.log('QRA-Firewall: Received analysis result', message.data);
    }
});
