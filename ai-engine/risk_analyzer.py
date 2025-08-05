"""
QRA-Firewall AI Risk Analysis Engine
Real-time transaction risk scoring and threat detection
"""

import asyncio
import json
import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
import numpy as np
import torch
import torch.nn as nn
from transformers import AutoTokenizer, AutoModel
import requests
from web3 import Web3
from eth_abi import decode_abi
import re

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class TransactionData:
    """Transaction data structure"""
    from_address: str
    to_address: str
    value: int
    data: str
    gas_limit: int
    chain_id: int
    nonce: int

@dataclass
class RiskAnalysis:
    """Risk analysis result"""
    risk_score: float
    confidence: float
    risk_factors: List[str]
    recommendations: List[str]
    threat_level: str
    contract_analysis: Optional[Dict] = None
    simulation_result: Optional[Dict] = None

@dataclass
class ContractAnalysis:
    """Smart contract analysis result"""
    bytecode_hash: str
    functions: List[str]
    external_calls: List[str]
    storage_access: List[str]
    suspicious_patterns: List[str]
    verification_status: str

class BytecodeAnalyzer:
    """Analyzes smart contract bytecode for malicious patterns"""
    
    def __init__(self):
        self.ml_model = self.load_ml_model()
        self.tokenizer = AutoTokenizer.from_pretrained("microsoft/DialoGPT-medium")
        self.pattern_database = self.load_patterns()
        
    def load_ml_model(self) -> nn.Module:
        """Load pre-trained ML model for bytecode classification"""
        # Simplified model for demo - in production would use actual trained model
        model = nn.Sequential(
            nn.Linear(512, 256),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(256, 128),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, 1),
            nn.Sigmoid()
        )
        return model
    
    def load_patterns(self) -> Dict[str, List[str]]:
        """Load known malicious patterns"""
        return {
            "infinite_mint": [
                "mint(address,uint256)",
                "mint(uint256)",
                "_mint(address,uint256)"
            ],
            "hidden_withdrawal": [
                "withdraw()",
                "emergencyWithdraw()",
                "ownerWithdraw()"
            ],
            "proxy_upgrade": [
                "upgradeTo(address)",
                "upgradeToAndCall(address,bytes)"
            ],
            "reentrancy": [
                "call.value(",
                "transfer(",
                "send("
            ],
            "access_control": [
                "onlyOwner",
                "onlyAdmin",
                "onlyAuthorized"
            ]
        }
    
    def analyze_contract(self, bytecode: str, address: str) -> ContractAnalysis:
        """Analyze smart contract bytecode"""
        try:
            # Decompile bytecode (simplified)
            decompiled = self.decompile_bytecode(bytecode)
            
            # Extract function signatures
            functions = self.extract_functions(decompiled)
            
            # Find external calls
            external_calls = self.find_external_calls(decompiled)
            
            # Analyze storage access
            storage_access = self.analyze_storage_access(decompiled)
            
            # Check for suspicious patterns
            suspicious_patterns = self.detect_suspicious_patterns(decompiled)
            
            # Check verification status
            verification_status = self.check_verification_status(address)
            
            return ContractAnalysis(
                bytecode_hash=self.calculate_bytecode_hash(bytecode),
                functions=functions,
                external_calls=external_calls,
                storage_access=storage_access,
                suspicious_patterns=suspicious_patterns,
                verification_status=verification_status
            )
            
        except Exception as e:
            logger.error(f"Error analyzing contract: {e}")
            return ContractAnalysis(
                bytecode_hash="",
                functions=[],
                external_calls=[],
                storage_access=[],
                suspicious_patterns=["Analysis failed"],
                verification_status="unknown"
            )
    
    def decompile_bytecode(self, bytecode: str) -> str:
        """Decompile bytecode to readable format"""
        # In production, would use proper decompiler like Ghidra or IDA Pro
        # For demo, return simplified representation
        return f"Decompiled bytecode for {bytecode[:10]}..."
    
    def extract_functions(self, decompiled: str) -> List[str]:
        """Extract function signatures from decompiled code"""
        # Simplified function extraction
        functions = []
        function_patterns = [
            r"function\s+(\w+)\s*\(",
            r"(\w+)\s*\([^)]*\)\s*external",
            r"(\w+)\s*\([^)]*\)\s*public"
        ]
        
        for pattern in function_patterns:
            matches = re.findall(pattern, decompiled)
            functions.extend(matches)
        
        return list(set(functions))
    
    def find_external_calls(self, decompiled: str) -> List[str]:
        """Find external contract calls"""
        external_calls = []
        call_patterns = [
            r"call\(",
            r"delegatecall\(",
            r"staticcall\(",
            r"transfer\(",
            r"send\("
        ]
        
        for pattern in call_patterns:
            if re.search(pattern, decompiled):
                external_calls.append(pattern.rstrip("("))
        
        return external_calls
    
    def analyze_storage_access(self, decompiled: str) -> List[str]:
        """Analyze storage access patterns"""
        storage_patterns = [
            r"sstore\(",
            r"sload\(",
            r"storage\[",
            r"mapping\("
        ]
        
        storage_access = []
        for pattern in storage_patterns:
            if re.search(pattern, decompiled):
                storage_access.append(pattern.rstrip("("))
        
        return storage_access
    
    def detect_suspicious_patterns(self, decompiled: str) -> List[str]:
        """Detect suspicious patterns in contract code"""
        suspicious = []
        
        for pattern_type, patterns in self.pattern_database.items():
            for pattern in patterns:
                if pattern.lower() in decompiled.lower():
                    suspicious.append(f"{pattern_type}: {pattern}")
        
        return suspicious
    
    def check_verification_status(self, address: str) -> str:
        """Check if contract is verified on Etherscan"""
        # In production, would make API call to Etherscan
        return "verified"  # Simplified for demo
    
    def calculate_bytecode_hash(self, bytecode: str) -> str:
        """Calculate hash of bytecode"""
        import hashlib
        return hashlib.sha256(bytecode.encode()).hexdigest()

class TransactionSimulator:
    """Simulates transaction execution to detect risks"""
    
    def __init__(self, rpc_url: str):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        self.fork_provider = None
    
    async def simulate_transaction(self, tx_data: TransactionData) -> Dict:
        """Simulate transaction execution"""
        try:
            # Create transaction object
            tx = {
                'from': tx_data.from_address,
                'to': tx_data.to_address,
                'value': tx_data.value,
                'data': tx_data.data,
                'gas': tx_data.gas_limit,
                'nonce': tx_data.nonce
            }
            
            # Simulate transaction (simplified)
            # In production, would use Tenderly API or local fork
            simulation_result = {
                'success': True,
                'gas_used': tx_data.gas_limit // 2,  # Simplified
                'state_changes': self.analyze_state_changes(tx),
                'risk_indicators': self.identify_risk_indicators(tx),
                'revert_reason': None
            }
            
            return simulation_result
            
        except Exception as e:
            logger.error(f"Simulation error: {e}")
            return {
                'success': False,
                'gas_used': 0,
                'state_changes': {},
                'risk_indicators': ['Simulation failed'],
                'revert_reason': str(e)
            }
    
    def analyze_state_changes(self, tx: Dict) -> Dict:
        """Analyze potential state changes"""
        changes = {
            'balance_changes': {},
            'storage_changes': {},
            'external_calls': []
        }
        
        # Simplified analysis
        if tx['value'] > 0:
            changes['balance_changes'] = {
                'from': -tx['value'],
                'to': tx['value']
            }
        
        return changes
    
    def identify_risk_indicators(self, tx: Dict) -> List[str]:
        """Identify risk indicators in transaction"""
        indicators = []
        
        # High value transfer
        if tx['value'] > Web3.to_wei(1, 'ether'):
            indicators.append('high_value_transfer')
        
        # Contract interaction
        if tx['data'] and tx['data'] != '0x':
            indicators.append('contract_interaction')
        
        # Gas limit analysis
        if tx['gas'] > 500000:
            indicators.append('high_gas_limit')
        
        return indicators

class ThreatIntelligenceAPI:
    """Interface to threat intelligence database"""
    
    def __init__(self, api_url: str, api_key: str):
        self.api_url = api_url
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json'
        })
    
    async def get_address_risk_score(self, address: str, chain_id: int) -> float:
        """Get risk score for an address"""
        try:
            response = await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: self.session.get(
                    f"{self.api_url}/risk_score",
                    params={'address': address, 'chain_id': chain_id}
                )
            )
            
            if response.status_code == 200:
                data = response.json()
                return data.get('risk_score', 50.0)
            else:
                logger.warning(f"Failed to get risk score: {response.status_code}")
                return 50.0
                
        except Exception as e:
            logger.error(f"Error getting risk score: {e}")
            return 50.0
    
    async def report_threat(self, threat_data: Dict) -> bool:
        """Report new threat to database"""
        try:
            response = await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: self.session.post(
                    f"{self.api_url}/threats",
                    json=threat_data
                )
            )
            
            return response.status_code == 200
            
        except Exception as e:
            logger.error(f"Error reporting threat: {e}")
            return False

class RiskScorer:
    """Calculates comprehensive risk scores"""
    
    def __init__(self):
        self.weights = {
            'contract_reputation': 0.30,
            'developer_trust': 0.25,
            'liquidity_analysis': 0.20,
            'historical_similarity': 0.15,
            'code_complexity': 0.10
        }
    
    def calculate_risk_score(
        self,
        tx_data: TransactionData,
        contract_analysis: ContractAnalysis,
        simulation_result: Dict,
        address_risk_score: float
    ) -> RiskAnalysis:
        """Calculate comprehensive risk score"""
        
        # Calculate individual risk factors
        contract_risk = self.calculate_contract_risk(contract_analysis)
        developer_risk = self.calculate_developer_risk(tx_data.to_address)
        liquidity_risk = self.calculate_liquidity_risk(tx_data)
        historical_risk = self.calculate_historical_risk(tx_data)
        complexity_risk = self.calculate_complexity_risk(contract_analysis)
        
        # Weighted risk score
        risk_score = (
            contract_risk * self.weights['contract_reputation'] +
            developer_risk * self.weights['developer_trust'] +
            liquidity_risk * self.weights['liquidity_analysis'] +
            historical_risk * self.weights['historical_similarity'] +
            complexity_risk * self.weights['code_complexity']
        )
        
        # Adjust based on address risk score
        risk_score = (risk_score + address_risk_score) / 2
        
        # Generate risk factors and recommendations
        risk_factors = self.generate_risk_factors(
            contract_analysis, simulation_result, risk_score
        )
        
        recommendations = self.generate_recommendations(risk_factors, risk_score)
        
        # Determine threat level
        threat_level = self.determine_threat_level(risk_score)
        
        # Calculate confidence
        confidence = self.calculate_confidence(
            contract_analysis, simulation_result
        )
        
        return RiskAnalysis(
            risk_score=risk_score,
            confidence=confidence,
            risk_factors=risk_factors,
            recommendations=recommendations,
            threat_level=threat_level,
            contract_analysis=contract_analysis.__dict__,
            simulation_result=simulation_result
        )
    
    def calculate_contract_risk(self, analysis: ContractAnalysis) -> float:
        """Calculate risk based on contract analysis"""
        risk = 50.0  # Base risk
        
        # Suspicious patterns
        risk += len(analysis.suspicious_patterns) * 10
        
        # External calls
        risk += len(analysis.external_calls) * 5
        
        # Verification status
        if analysis.verification_status != "verified":
            risk += 20
        
        return min(risk, 100.0)
    
    def calculate_developer_trust(self, address: str) -> float:
        """Calculate developer trust score"""
        # In production, would check developer reputation
        return 50.0  # Default score
    
    def calculate_liquidity_risk(self, tx_data: TransactionData) -> float:
        """Calculate liquidity-related risk"""
        risk = 50.0
        
        # High value transfers
        if tx_data.value > Web3.to_wei(1, 'ether'):
            risk += 20
        
        return min(risk, 100.0)
    
    def calculate_historical_risk(self, tx_data: TransactionData) -> float:
        """Calculate risk based on historical data"""
        # In production, would analyze transaction history
        return 50.0  # Default score
    
    def calculate_complexity_risk(self, analysis: ContractAnalysis) -> float:
        """Calculate risk based on code complexity"""
        risk = 50.0
        
        # More functions = higher complexity
        risk += len(analysis.functions) * 2
        
        return min(risk, 100.0)
    
    def generate_risk_factors(
        self,
        contract_analysis: ContractAnalysis,
        simulation_result: Dict,
        risk_score: float
    ) -> List[str]:
        """Generate list of risk factors"""
        factors = []
        
        if contract_analysis.suspicious_patterns:
            factors.append(f"Suspicious patterns detected: {len(contract_analysis.suspicious_patterns)}")
        
        if contract_analysis.verification_status != "verified":
            factors.append("Contract not verified")
        
        if simulation_result.get('risk_indicators'):
            factors.extend(simulation_result['risk_indicators'])
        
        if risk_score > 80:
            factors.append("Very high risk score")
        elif risk_score > 60:
            factors.append("High risk score")
        
        return factors
    
    def generate_recommendations(self, risk_factors: List[str], risk_score: float) -> List[str]:
        """Generate recommendations based on risk factors"""
        recommendations = []
        
        if risk_score > 80:
            recommendations.append("🚨 HIGH RISK: Consider blocking this transaction")
        elif risk_score > 60:
            recommendations.append("⚠️ MEDIUM RISK: Review transaction details carefully")
        else:
            recommendations.append("✅ LOW RISK: Transaction appears safe")
        
        if "Contract not verified" in risk_factors:
            recommendations.append("Verify contract source code before proceeding")
        
        if "Suspicious patterns" in str(risk_factors):
            recommendations.append("Review contract code for malicious patterns")
        
        return recommendations
    
    def determine_threat_level(self, risk_score: float) -> str:
        """Determine threat level based on risk score"""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        else:
            return "LOW"
    
    def calculate_confidence(
        self,
        contract_analysis: ContractAnalysis,
        simulation_result: Dict
    ) -> float:
        """Calculate confidence in risk assessment"""
        confidence = 70.0  # Base confidence
        
        # Higher confidence for verified contracts
        if contract_analysis.verification_status == "verified":
            confidence += 15
        
        # Higher confidence for successful simulations
        if simulation_result.get('success'):
            confidence += 10
        
        # Lower confidence for analysis failures
        if "Analysis failed" in contract_analysis.suspicious_patterns:
            confidence -= 20
        
        return max(min(confidence, 100.0), 0.0)

class QRAFirewallAI:
    """Main AI engine for QRA-Firewall"""
    
    def __init__(self, rpc_url: str, threat_api_url: str, threat_api_key: str):
        self.bytecode_analyzer = BytecodeAnalyzer()
        self.transaction_simulator = TransactionSimulator(rpc_url)
        self.threat_intelligence = ThreatIntelligenceAPI(threat_api_url, threat_api_key)
        self.risk_scorer = RiskScorer()
    
    async def analyze_transaction(self, tx_data: TransactionData) -> RiskAnalysis:
        """Complete transaction analysis pipeline"""
        try:
            logger.info(f"Analyzing transaction: {tx_data.from_address} -> {tx_data.to_address}")
            
            # Get contract bytecode if it's a contract interaction
            bytecode = ""
            if tx_data.data and tx_data.data != '0x':
                bytecode = await self.get_contract_bytecode(tx_data.to_address)
            
            # Analyze contract bytecode
            contract_analysis = self.bytecode_analyzer.analyze_contract(bytecode, tx_data.to_address)
            
            # Simulate transaction
            simulation_result = await self.transaction_simulator.simulate_transaction(tx_data)
            
            # Get address risk score
            address_risk_score = await self.threat_intelligence.get_address_risk_score(
                tx_data.to_address, tx_data.chain_id
            )
            
            # Calculate comprehensive risk score
            risk_analysis = self.risk_scorer.calculate_risk_score(
                tx_data, contract_analysis, simulation_result, address_risk_score
            )
            
            # Report high-risk threats
            if risk_analysis.risk_score > 80:
                await self.threat_intelligence.report_threat({
                    'address': tx_data.to_address,
                    'risk_score': risk_analysis.risk_score,
                    'risk_factors': risk_analysis.risk_factors,
                    'timestamp': datetime.now().isoformat()
                })
            
            logger.info(f"Analysis complete. Risk score: {risk_analysis.risk_score}")
            return risk_analysis
            
        except Exception as e:
            logger.error(f"Error in transaction analysis: {e}")
            return RiskAnalysis(
                risk_score=100.0,
                confidence=0.0,
                risk_factors=["Analysis failed"],
                recommendations=["Unable to analyze transaction"],
                threat_level="UNKNOWN"
            )
    
    async def get_contract_bytecode(self, address: str) -> str:
        """Get contract bytecode from blockchain"""
        try:
            # In production, would use Web3 to get bytecode
            # For demo, return empty string
            return ""
        except Exception as e:
            logger.error(f"Error getting bytecode: {e}")
            return ""

# Example usage
async def main():
    """Example usage of QRA-Firewall AI"""
    
    # Initialize AI engine
    ai_engine = QRAFirewallAI(
        rpc_url="https://mainnet.infura.io/v3/YOUR_PROJECT_ID",
        threat_api_url="https://api.qra-firewall.com",
        threat_api_key="your_api_key"
    )
    
    # Example transaction data
    tx_data = TransactionData(
        from_address="0x742d35Cc6634C0532925a3b8D4C9db96C4b4d8b6",
        to_address="0x1234567890123456789012345678901234567890",
        value=Web3.to_wei(0.1, 'ether'),
        data="0x",
        gas_limit=21000,
        chain_id=1,
        nonce=0
    )
    
    # Analyze transaction
    risk_analysis = await ai_engine.analyze_transaction(tx_data)
    
    # Print results
    print(f"Risk Score: {risk_analysis.risk_score}")
    print(f"Confidence: {risk_analysis.confidence}")
    print(f"Threat Level: {risk_analysis.threat_level}")
    print(f"Risk Factors: {risk_analysis.risk_factors}")
    print(f"Recommendations: {risk_analysis.recommendations}")

if __name__ == "__main__":
    asyncio.run(main())
