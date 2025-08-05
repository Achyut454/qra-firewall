// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title QRA-Firewall: Quantum-Resistant, AI-Driven Web3 Threat Firewall
 * @dev Main firewall contract for EVM chains
 */
contract QRAFirewall is Ownable, ReentrancyGuard {
    using ECDSA for bytes32;

    // Events
    event TxBlocked(address indexed user, address indexed target, uint256 riskScore, string reason);
    event TxApproved(address indexed user, address indexed target, uint256 riskScore);
    event TxDelayed(address indexed user, address indexed target, uint256 delaySeconds);
    event PolicyUpdated(string policyId, bool enabled);
    event RiskThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);

    // Structs
    struct Transaction {
        address target;
        uint256 value;
        bytes data;
        uint256 gasLimit;
        uint256 nonce;
        uint256 timestamp;
    }

    struct RiskAnalysis {
        uint256 riskScore;
        bool isMalicious;
        string[] riskFactors;
        uint256 confidence;
    }

    struct Policy {
        string id;
        bool enabled;
        uint256 riskThreshold;
        uint256 delaySeconds;
        bool requireMultiSig;
        address[] allowedTargets;
        address[] blockedTargets;
    }

    // State variables
    mapping(address => bool) public authorizedValidators;
    mapping(bytes32 => Transaction) public pendingTransactions;
    mapping(address => uint256) public userRiskScores;
    mapping(string => Policy) public policies;
    
    uint256 public riskThreshold = 70;
    uint256 public minDelaySeconds = 300; // 5 minutes
    uint256 public maxDelaySeconds = 86400; // 24 hours
    
    // Quantum-resistant signature verification
    mapping(bytes32 => bool) public usedQuantumSignatures;

    // Modifiers
    modifier onlyAuthorizedValidator() {
        require(authorizedValidators[msg.sender], "QRA: Unauthorized validator");
        _;
    }

    modifier onlyValidPolicy(string memory policyId) {
        require(policies[policyId].enabled, "QRA: Policy not enabled");
        _;
    }

    /**
     * @dev Validates a transaction before execution
     * @param target Target contract address
     * @param value ETH value to send
     * @param data Transaction data
     * @param gasLimit Gas limit for transaction
     * @return approved Whether transaction is approved
     * @return riskScore Calculated risk score
     */
    function validateTx(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 gasLimit
    ) external returns (bool approved, uint256 riskScore) {
        // Get user's current risk score
        uint256 userRisk = userRiskScores[msg.sender];
        
        // Basic validation
        require(target != address(0), "QRA: Invalid target address");
        require(gasLimit > 0, "QRA: Invalid gas limit");
        
        // Calculate transaction risk score
        riskScore = calculateRiskScore(target, value, data, userRisk);
        
        // Check against risk threshold
        if (riskScore > riskThreshold) {
            emit TxBlocked(msg.sender, target, riskScore, "Risk score exceeds threshold");
            return (false, riskScore);
        }
        
        // Check policy restrictions
        if (!checkPolicyCompliance(target, value, data)) {
            emit TxBlocked(msg.sender, target, riskScore, "Policy violation");
            return (false, riskScore);
        }
        
        emit TxApproved(msg.sender, target, riskScore);
        return (true, riskScore);
    }

    /**
     * @dev Delays a high-risk transaction for additional review
     * @param target Target contract address
     * @param value ETH value to send
     * @param data Transaction data
     * @param delaySeconds Delay duration in seconds
     * @return txHash Hash of the delayed transaction
     */
    function delayTx(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 delaySeconds
    ) external returns (bytes32 txHash) {
        require(delaySeconds >= minDelaySeconds, "QRA: Delay too short");
        require(delaySeconds <= maxDelaySeconds, "QRA: Delay too long");
        
        txHash = keccak256(abi.encodePacked(
            target,
            value,
            data,
            block.timestamp,
            msg.sender
        ));
        
        pendingTransactions[txHash] = Transaction({
            target: target,
            value: value,
            data: data,
            gasLimit: 0,
            nonce: 0,
            timestamp: block.timestamp + delaySeconds
        });
        
        emit TxDelayed(msg.sender, target, delaySeconds);
        return txHash;
    }

    /**
     * @dev Executes a delayed transaction after approval period
     * @param txHash Hash of the delayed transaction
     */
    function executeDelayedTx(bytes32 txHash) external nonReentrant {
        Transaction storage tx = pendingTransactions[txHash];
        require(tx.timestamp > 0, "QRA: Transaction not found");
        require(block.timestamp >= tx.timestamp, "QRA: Delay period not elapsed");
        
        // Execute the transaction
        (bool success, ) = tx.target.call{value: tx.value}(tx.data);
        require(success, "QRA: Transaction execution failed");
        
        // Clean up
        delete pendingTransactions[txHash];
    }

    /**
     * @dev Verifies quantum-resistant signature
     * @param messageHash Hash of the message
     * @param pqSignature Post-quantum signature
     * @return valid Whether signature is valid
     */
    function quantumSafeVerify(
        bytes32 messageHash,
        bytes calldata pqSignature
    ) external returns (bool valid) {
        require(!usedQuantumSignatures[messageHash], "QRA: Signature already used");
        
        // Verify post-quantum signature (simplified for demo)
        valid = verifyPQSignature(messageHash, pqSignature);
        
        if (valid) {
            usedQuantumSignatures[messageHash] = true;
        }
        
        return valid;
    }

    /**
     * @dev Updates user risk score (called by AI engine)
     * @param user User address
     * @param newRiskScore New risk score
     */
    function updateUserRiskScore(
        address user,
        uint256 newRiskScore
    ) external onlyAuthorizedValidator {
        require(newRiskScore <= 100, "QRA: Invalid risk score");
        userRiskScores[user] = newRiskScore;
    }

    /**
     * @dev Updates risk threshold
     * @param newThreshold New risk threshold
     */
    function updateRiskThreshold(uint256 newThreshold) external onlyOwner {
        require(newThreshold <= 100, "QRA: Invalid threshold");
        uint256 oldThreshold = riskThreshold;
        riskThreshold = newThreshold;
        emit RiskThresholdUpdated(oldThreshold, newThreshold);
    }

    /**
     * @dev Adds or removes authorized validator
     * @param validator Validator address
     * @param authorized Whether to authorize
     */
    function setValidator(address validator, bool authorized) external onlyOwner {
        authorizedValidators[validator] = authorized;
    }

    // Internal functions
    function calculateRiskScore(
        address target,
        uint256 value,
        bytes memory data,
        uint256 userRisk
    ) internal view returns (uint256) {
        uint256 score = userRisk;
        
        // Value-based risk
        if (value > 1 ether) {
            score += 10;
        }
        if (value > 10 ether) {
            score += 20;
        }
        
        // Contract interaction risk
        if (data.length > 0) {
            score += 15;
        }
        
        // Known malicious address check (simplified)
        if (isKnownMalicious(target)) {
            score += 50;
        }
        
        return score > 100 ? 100 : score;
    }

    function checkPolicyCompliance(
        address target,
        uint256 value,
        bytes memory data
    ) internal view returns (bool) {
        // Check default policy
        Policy storage defaultPolicy = policies["default"];
        if (defaultPolicy.enabled) {
            if (defaultPolicy.blockedTargets.length > 0) {
                for (uint i = 0; i < defaultPolicy.blockedTargets.length; i++) {
                    if (target == defaultPolicy.blockedTargets[i]) {
                        return false;
                    }
                }
            }
        }
        
        return true;
    }

    function isKnownMalicious(address target) internal view returns (bool) {
        // This would be connected to the threat intelligence database
        // For demo purposes, return false
        return false;
    }

    function verifyPQSignature(
        bytes32 messageHash,
        bytes memory signature
    ) internal pure returns (bool) {
        // Simplified post-quantum signature verification
        // In production, this would use actual PQC algorithms
        return signature.length > 0;
    }

    // Emergency functions
    function emergencyPause() external onlyOwner {
        // Implementation for emergency pause
    }

    function emergencyUnpause() external onlyOwner {
        // Implementation for emergency unpause
    }
}
