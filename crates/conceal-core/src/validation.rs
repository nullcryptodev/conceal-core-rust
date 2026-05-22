use std::collections::HashMap;
use crate::block::{Block, Transaction, TransactionInput, TransactionOutput};
use conceal_crypto::pow::verify_pow;
use conceal_crypto::ringct::verify_ring_signature_raw;
use conceal_crypto::{CnContext, CnGpuContext};

// ── Constants from CryptoNoteConfig.h ────────────────────────────────────────

const MONEY_SUPPLY: u64 = 200_000_000_000_000;
const START_BLOCK_REWARD: u64 = 5_000 * 1_000;
const MAX_BLOCK_REWARD: u64 = 15 * 1_000_000;
const MAX_BLOCK_REWARD_V1: u64 = 6 * 1_000_000;
const FOUNDATION_TRUST: u64 = 12_000_000 * 1_000_000;
const REWARD_INCREASE_INTERVAL: u64 = 21_900;
const UPGRADE_HEIGHT_V8: u64 = 661_300;
const MINED_MONEY_UNLOCK_WINDOW: u64 = 10;
pub const MAX_BLOCK_NUMBER: u64 = 500000000;

const REWARD_INCREASING_FACTOR: [u64; 49] = [
    0, 250000, 500000, 750000,
    1000000, 1250000, 1500000, 1750000,
    2000000, 2250000, 2500000, 2750000,
    3000000, 3250000, 3500000, 3750000,
    4000000, 4250000, 4500000, 4750000,
    5000000, 5250000, 5500000, 5750000,
    6000000, 6250000, 6500000, 6750000,
    7000000, 7250000, 7500000, 7750000,
    8000000, 8250000, 8500000, 8750000,
    9000000, 9250000, 9500000, 9750000,
    10000000, 10250000, 10500000, 10750000,
    11000000, 11250000, 11500000, 11750000,
    12000000,
];

// ── Helper to extract amount/key from any output variant ─────────────────────

impl TransactionOutput {
    pub fn amount(&self) -> u64 {
        match self {
            TransactionOutput::Key(ko) => ko.amount,
            TransactionOutput::Multisig(mo) => mo.amount,
            TransactionOutput::Deposit(dp) => dp.amount,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        match self {
            TransactionOutput::Key(ko) => ko.key,
            TransactionOutput::Multisig(mo) => mo.keys.first().copied().unwrap_or([0u8; 32]),
            TransactionOutput::Deposit(dp) => dp.key,
        }
    }
}

// ── Output tracking ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct OutputLocation {
    pub tx_hash: crate::hash::Hash,
    pub output_index: usize,
    pub public_key: [u8; 32],
    pub amount: u64,
}

// ── Spent key image tracker ──────────────────────────────────────────────────

pub struct SpentKeyImages {
    pub spent: HashMap<[u8; 32], u32>,
}

impl SpentKeyImages {
    pub fn new() -> Self {
        SpentKeyImages { spent: HashMap::new() }
    }

    pub fn is_spent(&self, key_image: &[u8; 32]) -> bool {
        self.spent.contains_key(key_image)
    }

    pub fn spent_count(&self) -> usize {
        self.spent.len()
    }

    pub fn mark_block_spent(&mut self, block: &Block, height: u32) {
        for input in &block.base_transaction.inputs {
            match input {
                TransactionInput::Key(ki) => {
                    self.spent.insert(ki.key_image, height);
                }
                TransactionInput::Multisig(mi) => {
                    self.spent.insert(mi.key_image, height);
                }
                TransactionInput::Base(_) => {}
            }
        }
    }

    pub fn validate_key_inputs(&self, block: &Block) -> Result<(), String> {
        for input in &block.base_transaction.inputs {
            let key_image = match input {
                TransactionInput::Key(ki) => ki.key_image,
                TransactionInput::Multisig(mi) => mi.key_image,
                TransactionInput::Base(_) => continue,
            };
            if self.is_spent(&key_image) {
                return Err(format!(
                    "Double spend: key_image {:02x?}...",
                    &key_image[..4]
                ));
            }
        }
        Ok(())
    }
}

// ── Output indexer ───────────────────────────────────────────────────────────

pub struct OutputIndexer {
    outputs: HashMap<u32, OutputLocation>,
    tx_outputs: HashMap<crate::hash::Hash, Vec<u32>>,
    next_global_index: u32,
}

impl OutputIndexer {
    pub fn new() -> Self {
        OutputIndexer {
            outputs: HashMap::new(),
            tx_outputs: HashMap::new(),
            next_global_index: 0,
        }
    }

    pub fn add_transaction_outputs(&mut self, tx_hash: &crate::hash::Hash, tx: &Transaction) {
        let mut output_indices = Vec::new();
        for (output_idx, output) in tx.outputs.iter().enumerate() {
            let global_index = self.next_global_index;
            self.next_global_index += 1;
            self.outputs.insert(global_index, OutputLocation {
                tx_hash: *tx_hash,
                output_index: output_idx,
                public_key: output.public_key(),
                amount: output.amount(),
            });
            output_indices.push(global_index);
        }
        self.tx_outputs.insert(*tx_hash, output_indices);
    }

    pub fn get_ring_members(&self, output_indices: &[u32]) -> Result<Vec<[u8; 32]>, String> {
        let mut public_keys = Vec::with_capacity(output_indices.len());
        for &idx in output_indices {
            match self.outputs.get(&idx) {
                Some(location) => public_keys.push(location.public_key),
                None => return Err(format!("Output index {} not found in blockchain", idx)),
            }
        }
        Ok(public_keys)
    }

    pub fn get_output_info(&self, global_index: u32) -> Option<&OutputLocation> {
        self.outputs.get(&global_index)
    }
}

// ── Block validation ─────────────────────────────────────────────────────────

pub fn verify_block_pow(
    cn_ctx: &mut CnContext,
    gpu_ctx: &mut CnGpuContext,
    block: &Block,
    difficulty: u64,
    height: u64,
) -> bool {
    let blob = build_block_hashing_blob(block);
    verify_pow(cn_ctx, gpu_ctx, &blob, difficulty, height, block.major_version)
}

pub fn check_pow_hash(hash: &crate::hash::Hash, difficulty: u64) -> bool {
    if difficulty == 0 {
        return true;
    }
    let val = u64::from_be_bytes([
        hash.0[0], hash.0[1], hash.0[2], hash.0[3],
        hash.0[4], hash.0[5], hash.0[6], hash.0[7],
    ]);
    let target = u64::MAX.checked_div(difficulty).unwrap_or(0);
    val <= target
}

// ── Reward calculations ──────────────────────────────────────────────────────

pub fn base_reward_function(height: u32, already_generated_coins: u64) -> u64 {
    if height == 1 {
        return FOUNDATION_TRUST;
    }

    let base_reward = if (height as u64) > UPGRADE_HEIGHT_V8 {
        MAX_BLOCK_REWARD_V1
    } else {
        let intervals = (height as u64) / REWARD_INCREASE_INTERVAL;
        let idx = intervals.min((REWARD_INCREASING_FACTOR.len() - 1) as u64) as usize;
        START_BLOCK_REWARD + REWARD_INCREASING_FACTOR[idx]
    };

    let base_reward = base_reward.min(MAX_BLOCK_REWARD);
    base_reward.min(MONEY_SUPPLY.saturating_sub(already_generated_coins))
}

pub fn get_block_reward(
    _median_size: usize,
    _current_block_size: usize,
    already_generated_coins: u64,
    _fee: u64,
    height: u32,
) -> Result<(u64, i64), String> {
    let base_reward = base_reward_function(height, already_generated_coins);
    Ok((base_reward, base_reward as i64))
}

// ── Miner transaction validation ─────────────────────────────────────────────

pub fn validate_miner_transaction(block: &Block, height: u32) -> Result<(), String> {
    let tx = &block.base_transaction;

    if tx.inputs.len() != 1 {
        return Err(format!("coinbase tx has {} inputs, expected 1", tx.inputs.len()));
    }

    let block_index = match &tx.inputs[0] {
        TransactionInput::Base(bi) => bi.block_index,
        _ => return Err("coinbase tx input is not BaseInput".into()),
    };

    if block_index != height {
        return Err(format!("coinbase block_index {} != height {}", block_index, height));
    }

    let expected_unlock = height as u64 + MINED_MONEY_UNLOCK_WINDOW;
    if tx.unlock_time != expected_unlock {
        return Err(format!(
            "coinbase unlock_time {} != expected {}",
            tx.unlock_time, expected_unlock
        ));
    }

    for (i, output) in tx.outputs.iter().enumerate() {
        if output.amount() == 0 {
            return Err(format!("coinbase output {} has zero amount", i));
        }
    }

    let total_out: u64 = tx.outputs.iter().map(|o| o.amount()).sum();
    let (expected_reward, _) = get_block_reward(0, 0, 0, 0, height)?;
    if total_out > expected_reward.saturating_add(10) {
        return Err(format!(
            "coinbase amount {} exceeds expected reward {} at height {}",
            total_out, expected_reward, height
        ));
    }

    check_outs_overflow(tx)?;
    Ok(())
}

pub fn check_outs_overflow(tx: &Transaction) -> Result<(), String> {
    let mut money: u64 = 0;
    for output in &tx.outputs {
        money = money.checked_add(output.amount())
            .ok_or("output money overflow")?;
    }
    Ok(())
}

// ── Signature validation ─────────────────────────────────────────────────────

pub fn validate_transaction_signatures(
    tx: &Transaction,
    prefix_hash: &crate::hash::Hash,
    indexer: &OutputIndexer,
) -> Result<(), String> {
    if tx.inputs.len() != tx.signatures.len() {
        return Err(format!(
            "Transaction has {} inputs but {} signature sets",
            tx.inputs.len(),
            tx.signatures.len()
        ));
    }

    for (input_idx, input) in tx.inputs.iter().enumerate() {
        let signatures = &tx.signatures[input_idx];

        match input {
            TransactionInput::Key(key_input) => {
                let expected_sig_len = key_input.output_indexes.len() * 64;
                if signatures.len() != expected_sig_len {
                    return Err(format!(
                        "Input {} has {} signatures but ring size {}",
                        input_idx,
                        signatures.len() / 64,
                        key_input.output_indexes.len()
                    ));
                }

                let public_keys = fetch_ring_public_keys(
                    &key_input.output_indexes,
                    input_idx,
                    indexer,
                )?;

                let valid = verify_ring_signature_raw(
                    prefix_hash.as_bytes(),
                    &key_input.key_image,
                    &public_keys,
                    signatures,
                );

                if !valid {
                    return Err(format!(
                        "Ring signature verification failed for input {}",
                        input_idx
                    ));
                }
            }
            TransactionInput::Multisig(_mi) => {
                // Multisig signature verification — stubbed for now
                // TODO: Implement proper multisig verification
            }
            TransactionInput::Base(_) => {
                if !signatures.is_empty() {
                    return Err(format!(
                        "Input {} is base input but has {} signatures",
                        input_idx,
                        signatures.len()
                    ));
                }
            }
        }
    }

    Ok(())
}

pub fn fetch_ring_public_keys(
    output_indexes: &[u32],
    _input_idx: usize,
    indexer: &OutputIndexer,
) -> Result<Vec<[u8; 32]>, String> {
    indexer.get_ring_members(output_indexes)
}

pub fn validate_transaction(
    tx: &Transaction,
    block_height: u64,
    indexer: &OutputIndexer,
) -> Result<(), String> {
    if tx.inputs.is_empty() {
        return Err("Transaction has no inputs".into());
    }
    if tx.outputs.is_empty() {
        return Err("Transaction has no outputs".into());
    }
    if tx.version != 1 {
        return Err(format!("Unsupported transaction version: {}", tx.version));
    }
    if tx.unlock_time > block_height && tx.unlock_time < MAX_BLOCK_NUMBER {
        return Err(format!(
            "Transaction unlock time {} > current height {}",
            tx.unlock_time, block_height
        ));
    }

    check_outs_overflow(tx)?;

    let prefix_hash = tx.prefix_hash();
    validate_transaction_signatures(tx, &prefix_hash, indexer)?;

    Ok(())
}

// ── Block hashing blob ───────────────────────────────────────────────────────

fn build_block_hashing_blob(block: &Block) -> Vec<u8> {
    let mut blob = Vec::new();
    crate::block::write_varint(&mut blob, block.major_version as u64);
    crate::block::write_varint(&mut blob, block.minor_version as u64);
    crate::block::write_varint(&mut blob, block.timestamp);
    blob.extend_from_slice(block.prev_hash.as_bytes());
    blob.extend_from_slice(&block.nonce.to_le_bytes());

    let mut tx_ids = vec![block.base_transaction.prefix_hash()];
    tx_ids.extend_from_slice(&block.transaction_hashes);
    let merkle_root = crate::hash::tree_hash(&tx_ids);

    blob.extend_from_slice(merkle_root.as_bytes());
    crate::block::write_varint(&mut blob, (block.transaction_hashes.len() + 1) as u64);

    blob
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{BaseInput, KeyInput, KeyOutput};
    use crate::hash::Hash;

    fn make_coinbase_block(height: u32, amount: u64) -> Block {
        Block {
            major_version: 1, minor_version: 0,
            nonce: 0, timestamp: 0,
            prev_hash: Hash::NULL,
            base_transaction: Transaction {
                version: 1,
                unlock_time: height as u64 + MINED_MONEY_UNLOCK_WINDOW,
                inputs: vec![TransactionInput::Base(BaseInput { block_index: height })],
                outputs: vec![TransactionOutput::Key(KeyOutput { amount, key: [0u8; 32] })],
                extra: vec![],
                signatures: vec![],
            },
            transaction_hashes: vec![],
        }
    }

    #[test]
    fn test_base_reward_genesis() {
        let reward = base_reward_function(0, 0);
        assert!(reward > 0);
    }

    #[test]
    fn test_validate_miner_tx_valid() {
        let block = make_coinbase_block(0, 5_000_000);
        assert!(validate_miner_transaction(&block, 0).is_ok());
    }

    #[test]
    fn test_validate_miner_tx_wrong_height() {
        let block = make_coinbase_block(5, 5_000_000);
        assert!(validate_miner_transaction(&block, 0).is_err());
    }

    #[test]
    fn test_validate_miner_tx_wrong_unlock() {
        let mut block = make_coinbase_block(100, 5_000_000);
        block.base_transaction.unlock_time = 0;
        assert!(validate_miner_transaction(&block, 100).is_err());
    }

    #[test]
    fn test_key_image_tracking() {
        let mut tracker = SpentKeyImages::new();
        let key_img = [1u8; 32];

        let block = Block {
            major_version: 1, minor_version: 0,
            nonce: 0, timestamp: 0,
            prev_hash: Hash::NULL,
            base_transaction: Transaction {
                version: 1, unlock_time: 0,
                inputs: vec![TransactionInput::Key(KeyInput {
                    amount: 100,
                    output_indexes: vec![0],
                    key_image: key_img,
                })],
                outputs: vec![],
                extra: vec![],
                signatures: vec![vec![]],
            },
            transaction_hashes: vec![],
        };

        assert!(tracker.validate_key_inputs(&block).is_ok());
        tracker.mark_block_spent(&block, 100);
        assert!(tracker.is_spent(&key_img));
        assert!(tracker.validate_key_inputs(&block).is_err());
    }
}