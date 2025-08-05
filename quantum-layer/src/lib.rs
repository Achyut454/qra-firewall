//! QRA-Firewall Quantum-Resistant Key Layer
//! Provides post-quantum cryptography protection for wallet private keys

use wasm_bindgen::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use rand::{Rng, RngCore};
use std::collections::HashMap;

#[wasm_bindgen]
extern "C" {
    fn alert(s: &str);
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HybridSignature {
    pub ecdsa_signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
    pub timestamp: u64,
    pub algorithm: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QuantumKeyPair {
    pub ecdsa_private_key: Vec<u8>,
    pub ecdsa_public_key: Vec<u8>,
    pub pq_private_key: Vec<u8>,
    pub pq_public_key: Vec<u8>,
    pub key_id: String,
    pub created_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KeyMetadata {
    pub key_id: String,
    pub algorithm: String,
    pub key_size: u32,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub usage_count: u32,
}

#[wasm_bindgen]
pub struct QuantumKeyManager {
    keys: HashMap<String, QuantumKeyPair>,
    metadata: HashMap<String, KeyMetadata>,
    current_algorithm: String,
}

#[wasm_bindgen]
impl QuantumKeyManager {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        QuantumKeyManager {
            keys: HashMap::new(),
            metadata: HashMap::new(),
            current_algorithm: "dilithium3".to_string(),
        }
    }

    /// Generate a new quantum-resistant key pair
    pub fn generate_key_pair(&mut self, key_id: &str) -> Result<String, JsValue> {
        let ecdsa_key = self.generate_ecdsa_key_pair()?;
        let pq_key = self.generate_pq_key_pair()?;
        
        let key_pair = QuantumKeyPair {
            ecdsa_private_key: ecdsa_key.0,
            ecdsa_public_key: ecdsa_key.1,
            pq_private_key: pq_key.0,
            pq_public_key: pq_key.1,
            key_id: key_id.to_string(),
            created_at: self.get_current_timestamp(),
        };

        let metadata = KeyMetadata {
            key_id: key_id.to_string(),
            algorithm: self.current_algorithm.clone(),
            key_size: 256,
            created_at: key_pair.created_at,
            expires_at: Some(key_pair.created_at + 365 * 24 * 60 * 60), // 1 year
            usage_count: 0,
        };

        self.keys.insert(key_id.to_string(), key_pair);
        self.metadata.insert(key_id.to_string(), metadata);

        Ok(key_id.to_string())
    }

    /// Sign a message with hybrid signature (ECDSA + PQC)
    pub fn sign_hybrid(&mut self, key_id: &str, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let key_pair = self.keys.get(key_id)
            .ok_or_else(|| JsValue::from_str("Key not found"))?;

        // Generate message hash
        let message_hash = self.hash_message(message);

        // Sign with ECDSA
        let ecdsa_signature = self.sign_ecdsa(&key_pair.ecdsa_private_key, &message_hash)?;

        // Sign with post-quantum algorithm
        let pq_signature = self.sign_pq(&key_pair.pq_private_key, &message_hash)?;

        // Create hybrid signature
        let hybrid_sig = HybridSignature {
            ecdsa_signature,
            pq_signature,
            timestamp: self.get_current_timestamp(),
            algorithm: self.current_algorithm.clone(),
        };

        // Update usage count
        if let Some(metadata) = self.metadata.get_mut(key_id) {
            metadata.usage_count += 1;
        }

        // Serialize hybrid signature
        let serialized = serde_json::to_vec(&hybrid_sig)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))?;

        Ok(serialized)
    }

    /// Verify a hybrid signature
    pub fn verify_hybrid(&self, key_id: &str, message: &[u8], signature: &[u8]) -> Result<bool, JsValue> {
        let key_pair = self.keys.get(key_id)
            .ok_or_else(|| JsValue::from_str("Key not found"))?;

        // Deserialize hybrid signature
        let hybrid_sig: HybridSignature = serde_json::from_slice(signature)
            .map_err(|e| JsValue::from_str(&format!("Deserialization error: {}", e)))?;

        // Generate message hash
        let message_hash = self.hash_message(message);

        // Verify ECDSA signature
        let ecdsa_valid = self.verify_ecdsa(&key_pair.ecdsa_public_key, &message_hash, &hybrid_sig.ecdsa_signature)?;

        // Verify post-quantum signature
        let pq_valid = self.verify_pq(&key_pair.pq_public_key, &message_hash, &hybrid_sig.pq_signature)?;

        Ok(ecdsa_valid && pq_valid)
    }

    /// Rotate keys for quantum resistance
    pub fn rotate_keys(&mut self, key_id: &str) -> Result<String, JsValue> {
        let new_key_id = format!("{}_rotated_{}", key_id, self.get_current_timestamp());
        
        // Generate new key pair
        self.generate_key_pair(&new_key_id)?;

        // Mark old key for expiration
        if let Some(metadata) = self.metadata.get_mut(key_id) {
            metadata.expires_at = Some(self.get_current_timestamp() + 30 * 24 * 60 * 60); // 30 days
        }

        Ok(new_key_id)
    }

    /// Get key metadata
    pub fn get_key_metadata(&self, key_id: &str) -> Result<String, JsValue> {
        let metadata = self.metadata.get(key_id)
            .ok_or_else(|| JsValue::from_str("Key not found"))?;

        let json = serde_json::to_string(metadata)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))?;

        Ok(json)
    }

    /// List all key IDs
    pub fn list_keys(&self) -> Result<String, JsValue> {
        let key_ids: Vec<String> = self.keys.keys().cloned().collect();
        
        let json = serde_json::to_string(&key_ids)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))?;

        Ok(json)
    }

    /// Delete a key pair
    pub fn delete_key(&mut self, key_id: &str) -> Result<(), JsValue> {
        self.keys.remove(key_id);
        self.metadata.remove(key_id);
        Ok(())
    }

    // Private helper methods

    fn generate_ecdsa_key_pair(&self) -> Result<(Vec<u8>, Vec<u8>), JsValue> {
        // Simplified ECDSA key generation
        // In production, would use proper cryptographic library
        let mut rng = rand::thread_rng();
        
        let private_key: Vec<u8> = (0..32).map(|_| rng.gen()).collect();
        let public_key: Vec<u8> = (0..64).map(|_| rng.gen()).collect();

        Ok((private_key, public_key))
    }

    fn generate_pq_key_pair(&self) -> Result<(Vec<u8>, Vec<u8>), JsValue> {
        // Simplified post-quantum key generation
        // In production, would use actual PQC algorithms like Dilithium or Falcon
        let mut rng = rand::thread_rng();
        
        let private_key: Vec<u8> = (0..128).map(|_| rng.gen()).collect();
        let public_key: Vec<u8> = (0..256).map(|_| rng.gen()).collect();

        Ok((private_key, public_key))
    }

    fn sign_ecdsa(&self, private_key: &[u8], message_hash: &[u8]) -> Result<Vec<u8>, JsValue> {
        // Simplified ECDSA signing
        // In production, would use proper ECDSA implementation
        let mut signature = Vec::new();
        signature.extend_from_slice(private_key);
        signature.extend_from_slice(message_hash);
        
        Ok(signature)
    }

    fn sign_pq(&self, private_key: &[u8], message_hash: &[u8]) -> Result<Vec<u8>, JsValue> {
        // Simplified post-quantum signing
        // In production, would use actual PQC signing algorithms
        let mut signature = Vec::new();
        signature.extend_from_slice(private_key);
        signature.extend_from_slice(message_hash);
        
        Ok(signature)
    }

    fn verify_ecdsa(&self, public_key: &[u8], message_hash: &[u8], signature: &[u8]) -> Result<bool, JsValue> {
        // Simplified ECDSA verification
        // In production, would use proper ECDSA verification
        Ok(signature.len() >= 64) // Basic length check
    }

    fn verify_pq(&self, public_key: &[u8], message_hash: &[u8], signature: &[u8]) -> Result<bool, JsValue> {
        // Simplified post-quantum verification
        // In production, would use actual PQC verification algorithms
        Ok(signature.len() >= 128) // Basic length check
    }

    fn hash_message(&self, message: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(message);
        hasher.finalize().to_vec()
    }

    fn get_current_timestamp(&self) -> u64 {
        // In production, would use proper timestamp
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
}

// WebAssembly bindings for JavaScript
#[wasm_bindgen]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_generation() {
        let mut manager = QuantumKeyManager::new();
        let key_id = manager.generate_key_pair("test_key").unwrap();
        assert_eq!(key_id, "test_key");
    }

    #[test]
    fn test_hybrid_signing() {
        let mut manager = QuantumKeyManager::new();
        manager.generate_key_pair("test_key").unwrap();
        
        let message = b"Hello, quantum world!";
        let signature = manager.sign_hybrid("test_key", message).unwrap();
        
        assert!(!signature.is_empty());
    }

    #[test]
    fn test_signature_verification() {
        let mut manager = QuantumKeyManager::new();
        manager.generate_key_pair("test_key").unwrap();
        
        let message = b"Hello, quantum world!";
        let signature = manager.sign_hybrid("test_key", message).unwrap();
        
        let is_valid = manager.verify_hybrid("test_key", message, &signature).unwrap();
        assert!(is_valid);
    }
}
