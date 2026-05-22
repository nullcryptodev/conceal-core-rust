use crate::hash::Hash;

macro_rules! println {
    ($($arg:tt)*) => {{}};
}

/// Varint writing helper - must be defined before usage
pub fn write_varint(buf: &mut Vec<u8>, value: u64) {
    let mut v = value;
    while v >= 0x80 {
        buf.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

/// Varint reading from a byte slice
pub struct VarintReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> VarintReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        VarintReader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn read_u8(&mut self) -> Option<u8> {
        self.read_varint_u64().map(|v| v as u8)
    }
    pub fn read_u32(&mut self) -> Option<u32> {
        self.read_varint_u64().map(|v| v as u32)
    }
    pub fn read_u64(&mut self) -> Option<u64> {
        self.read_varint_u64()
    }

    pub fn read_fixed_u8(&mut self) -> Option<u8> {
        if self.pos >= self.data.len() {
            return None;
        }
        let val = self.data[self.pos];
        self.pos += 1;
        Some(val)
    }

    pub fn read_fixed_u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.data.len() {
            return None;
        }
        let val = u32::from_le_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Some(val)
    }

    pub fn read_bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        if self.pos + N > self.data.len() {
            return None;
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&self.data[self.pos..self.pos + N]);
        self.pos += N;
        Some(arr)
    }

    pub fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.pos + len > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Some(slice)
    }

    fn read_varint_u64(&mut self) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            if self.pos >= self.data.len() {
                return None;
            }
            let byte = self.data[self.pos];
            self.pos += 1;
            result |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
        Some(result)
    }

    fn read_packvarint(&mut self) -> Option<usize> {
        if self.pos >= self.data.len() {
            return None;
        }
        let first = self.data[self.pos];
        self.pos += 1;
        let marker = first & 0x03;
        match marker {
            0 => Some((first >> 2) as usize),
            1 => {
                if self.pos >= self.data.len() {
                    return None;
                }
                let val = u16::from_le_bytes([first, self.data[self.pos]]);
                self.pos += 1;
                Some((val >> 2) as usize)
            }
            2 => {
                if self.pos + 3 > self.data.len() {
                    return None;
                }
                let val = u32::from_le_bytes([
                    first,
                    self.data[self.pos],
                    self.data[self.pos + 1],
                    self.data[self.pos + 2],
                ]);
                self.pos += 3;
                Some((val >> 2) as usize)
            }
            _ => {
                if self.pos + 7 > self.data.len() {
                    return None;
                }
                let val = u64::from_le_bytes([
                    first,
                    self.data[self.pos],
                    self.data[self.pos + 1],
                    self.data[self.pos + 2],
                    self.data[self.pos + 3],
                    self.data[self.pos + 4],
                    self.data[self.pos + 5],
                    self.data[self.pos + 6],
                ]);
                self.pos += 7;
                Some((val >> 2) as usize)
            }
        }
    }

    fn read_kv_field(&mut self) -> Option<(Vec<u8>, u8)> {
        let name_len = self.read_fixed_u8()? as usize;
        let name = self.read_slice(name_len)?.to_vec();
        let ftype = self.read_fixed_u8()?;
        Some((name, ftype))
    }

    fn skip_kv_value(&mut self, ftype: u8) -> Option<()> {
        match ftype {
            0x08 => {
                self.pos += 1;
            }
            0x06 => {
                self.pos += 4;
            }
            0x05 => {
                self.pos += 8;
            }
            0x0A => {
                let size = self.read_packvarint()?;
                self.pos += size;
            }
            0x0C => {
                let field_count = self.read_packvarint()?;
                for _ in 0..field_count {
                    let (_, ft) = self.read_kv_field()?;
                    self.skip_kv_value(ft)?;
                }
            }
            _ => {
                return None;
            }
        }
        Some(())
    }
}

#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub major_version: u8,
    pub minor_version: u8,
    pub nonce: u32,
    pub timestamp: u64,
    pub prev_hash: Hash,
}

// ─── Output types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct KeyOutput {
    pub amount: u64,
    pub key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct MultisigOutput {
    pub amount: u64,
    pub required_signatures: u8,
    pub keys: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct DepositOutput {
    pub amount: u64,
    pub key: [u8; 32],
    pub term: u32,
}

#[derive(Debug, Clone)]
pub enum TransactionOutput {
    Key(KeyOutput),
    Multisig(MultisigOutput),
    Deposit(DepositOutput),
}

// ─── Input types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct BaseInput {
    pub block_index: u32,
}

#[derive(Debug, Clone)]
pub struct KeyInput {
    pub amount: u64,
    pub output_indexes: Vec<u32>,
    pub key_image: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct MultisigInput {
    pub amount: u64,
    pub output_indexes: Vec<u32>,
    pub key_image: [u8; 32],
    pub required_signatures: u8,
}

#[derive(Debug, Clone)]
pub enum TransactionInput {
    Base(BaseInput),
    Key(KeyInput),
    Multisig(MultisigInput),
}

// ─── Transaction & Block ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Transaction {
    pub version: u8,
    pub unlock_time: u64,
    pub inputs: Vec<TransactionInput>,
    pub outputs: Vec<TransactionOutput>,
    pub extra: Vec<u8>,
    pub signatures: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub major_version: u8,
    pub minor_version: u8,
    pub nonce: u32,
    pub timestamp: u64,
    pub prev_hash: Hash,
    pub base_transaction: Transaction,
    pub transaction_hashes: Vec<Hash>,
}

#[derive(Debug, Clone)]
pub struct BlockCompleteEntry {
    pub block: Vec<u8>,
    pub txs: Vec<Vec<u8>>,
}

// ─── Block impl ──────────────────────────────────────────────────────────────

impl Block {
    pub fn height(&self) -> u32 {
        match self.base_transaction.inputs.first() {
            Some(TransactionInput::Base(bi)) => bi.block_index,
            _ => 0,
        }
    }

    pub fn from_bytes(data: &[u8]) -> Option<Block> {
        let mut r = VarintReader::new(data);
        let major_version = r.read_u8()?;
        let minor_version = r.read_u8()?;
        let timestamp = r.read_u64()?;
        let prev_hash = Hash(r.read_bytes::<32>()?);
        let nonce = r.read_fixed_u32()?;
        let base_transaction = Transaction::from_reader(&mut r)?;
        let tx_count = r.read_varint_u64().unwrap_or(0) as usize;
        let mut transaction_hashes = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            transaction_hashes.push(Hash(r.read_bytes::<32>()?));
        }
        Some(Block {
            major_version,
            minor_version,
            nonce,
            timestamp,
            prev_hash,
            base_transaction,
            transaction_hashes,
        })
    }

    pub fn hash(&self) -> Hash {
        let mut header = Vec::new();
        write_varint(&mut header, self.major_version as u64);
        write_varint(&mut header, self.minor_version as u64);
        write_varint(&mut header, self.timestamp);
        header.extend_from_slice(self.prev_hash.as_bytes());
        header.extend_from_slice(&self.nonce.to_le_bytes());

        let mut tx_ids = vec![self.base_transaction.prefix_hash()];
        tx_ids.extend_from_slice(&self.transaction_hashes);
        let merkle_root = crate::hash::tree_hash(&tx_ids);

        let mut blob = header;
        blob.extend_from_slice(merkle_root.as_bytes());
        write_varint(&mut blob, (self.transaction_hashes.len() + 1) as u64);

        crate::hash::cn_fast_hash(&blob)
    }
}

// ─── Transaction impl ────────────────────────────────────────────────────────

impl Transaction {

    pub fn from_bytes(data: &[u8]) -> Option<Transaction> {
        let mut r = VarintReader::new(data);
        Transaction::from_reader(&mut r)
    }

    fn from_reader(r: &mut VarintReader) -> Option<Transaction> {
        let version = r.read_u8()?;
        let unlock_time = r.read_u64()?;

        let input_count = r.read_varint_u64()? as usize;
        if input_count > 1000 {
            return None;
        }
        let mut inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            inputs.push(TransactionInput::from_reader(r)?);
        }

        let output_count = r.read_varint_u64()? as usize;
        if output_count > 1000 {
            return None;
        }
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            outputs.push(TransactionOutput::from_reader(r)?);
        }

        let extra_len = r.read_varint_u64()? as usize;
        if extra_len > 1024 * 1024 {
            return None;
        }
        let extra = r.read_slice(extra_len)?.to_vec();

        let sig_count = r.read_varint_u64()? as usize;
        if sig_count > 1000 {
            return None;
        }
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            let ring_size = r.read_varint_u64()? as usize;
            if ring_size > 10000 {
                return None;
            }
            let mut sigs = Vec::with_capacity(ring_size * 64);
            for _ in 0..ring_size {
                sigs.extend_from_slice(&r.read_bytes::<64>()?);
            }
            signatures.push(sigs);
        }

        Some(Transaction {
            version,
            unlock_time,
            inputs,
            outputs,
            extra,
            signatures,
        })
    }

    pub fn prefix_hash(&self) -> Hash {
        let mut data = Vec::new();
        write_varint(&mut data, self.version as u64);
        write_varint(&mut data, self.unlock_time);
        write_varint(&mut data, self.inputs.len() as u64);
        for input in &self.inputs {
            match input {
                TransactionInput::Base(bi) => {
                    data.push(0xFF);
                    write_varint(&mut data, bi.block_index as u64);
                }
                TransactionInput::Key(ki) => {
                    data.push(0x02);
                    write_varint(&mut data, ki.amount);
                    write_varint(&mut data, ki.output_indexes.len() as u64);
                    for idx in &ki.output_indexes {
                        write_varint(&mut data, *idx as u64);
                    }
                    data.extend_from_slice(&ki.key_image);
                }
                TransactionInput::Multisig(mi) => {
                    data.push(0x03);
                    write_varint(&mut data, mi.amount);
                    data.push(mi.required_signatures);
                    write_varint(&mut data, mi.output_indexes.len() as u64);
                    for idx in &mi.output_indexes {
                        write_varint(&mut data, *idx as u64);
                    }
                    data.extend_from_slice(&mi.key_image);
                }
            }
        }
        write_varint(&mut data, self.outputs.len() as u64);
        for output in &self.outputs {
            match output {
                TransactionOutput::Key(ko) => {
                    write_varint(&mut data, ko.amount);
                    data.push(0x02);
                    data.extend_from_slice(&ko.key);
                }
                TransactionOutput::Multisig(mo) => {
                    write_varint(&mut data, mo.amount);
                    data.push(0x03);
                    data.push(mo.required_signatures);
                    write_varint(&mut data, mo.keys.len() as u64);
                    for key in &mo.keys {
                        data.extend_from_slice(key);
                    }
                }
                TransactionOutput::Deposit(dp) => {
                    write_varint(&mut data, dp.amount);
                    data.push(0x04);
                    data.extend_from_slice(&dp.key);
                    write_varint(&mut data, dp.term as u64);
                }
            }
        }
        write_varint(&mut data, self.extra.len() as u64);
        data.extend_from_slice(&self.extra);
        crate::hash::cn_fast_hash(&data)
    }
}

// ─── Input parsing ───────────────────────────────────────────────────────────

impl TransactionInput {
    fn from_reader(r: &mut VarintReader) -> Option<TransactionInput> {
        let input_type = r.read_fixed_u8()?;
        match input_type {
            0xFF => {
                let block_index = r.read_u32()?;
                Some(TransactionInput::Base(BaseInput { block_index }))
            }
            0x02 => {
                let amount = r.read_u64()?;
                let n = r.read_varint_u64()? as usize;
                let mut idxs = Vec::with_capacity(n);
                for _ in 0..n {
                    idxs.push(r.read_u32()?);
                }
                Some(TransactionInput::Key(KeyInput {
                    amount,
                    output_indexes: idxs,
                    key_image: r.read_bytes::<32>()?,
                }))
            }
            0x03 => {
                let amount = r.read_u64()?;
                let required_sigs = r.read_fixed_u8()?;
                let n = r.read_varint_u64()? as usize;
                let mut idxs = Vec::with_capacity(n);
                for _ in 0..n {
                    idxs.push(r.read_u32()?);
                }
                Some(TransactionInput::Multisig(MultisigInput {
                    amount,
                    output_indexes: idxs,
                    key_image: r.read_bytes::<32>()?,
                    required_signatures: required_sigs,
                }))
            }
            _ => None,
        }
    }
}

// ─── Output parsing ──────────────────────────────────────────────────────────

impl TransactionOutput {
    fn from_reader(r: &mut VarintReader) -> Option<TransactionOutput> {
        let amount = r.read_u64()?;
        let otype = r.read_fixed_u8()?;
        match otype {
            0x02 => {
                let key = r.read_bytes::<32>()?;
                Some(TransactionOutput::Key(KeyOutput { amount, key }))
            }
            0x03 => {
                let required = r.read_fixed_u8()?;
                let n = r.read_varint_u64()? as usize;
                let mut keys = Vec::with_capacity(n);
                for _ in 0..n {
                    keys.push(r.read_bytes::<32>()?);
                }
                Some(TransactionOutput::Multisig(MultisigOutput {
                    amount,
                    required_signatures: required,
                    keys,
                }))
            }
            0x04 => {
                let key = r.read_bytes::<32>()?;
                let term = r.read_u32()?;
                Some(TransactionOutput::Deposit(DepositOutput {
                    amount,
                    key,
                    term,
                }))
            }
            _ => None,
        }
    }
}

// ─── Block response parsing ─────────────────────────────────────────────────
pub fn parse_blocks_from_response(payload: &[u8]) -> Vec<BlockCompleteEntry> {
    let mut entries = Vec::new();
    if payload.len() < 12 {
        return entries;
    }
    let mut r = VarintReader::new(payload);
    r.pos = 9;
    let _root_size = r.read_packvarint();
    loop {
        if r.pos + 2 > r.data.len() {
            break;
        }
        let (name, ftype) = match r.read_kv_field() {
            Some(v) => v,
            None => break,
        };
        // Sanity check: field names should be short ASCII
        if name.len() > 64 || name.iter().any(|&b| b < 0x20 || b > 0x7e) {
            break;
        }
        if name == b"blocks" && ftype == 0x8C {
            let array_size = match r.read_packvarint() {
                Some(s) => s,
                None => break,
            };
            for _ in 0..array_size {
                if r.pos + 1 > r.data.len() {
                    break;
                }
                let field_count = match r.read_packvarint() {
                    Some(c) => c,
                    None => break,
                };
                let mut block_data = Vec::new();
                let mut txs_data = Vec::new();
                let mut valid_entry = true;
                for _ in 0..field_count {
                    let (fname, ftype) = match r.read_kv_field() {
                        Some(v) => v,
                        None => {
                            valid_entry = false;
                            break;
                        }
                    };
                    // Sanity check field name
                    if fname.len() > 64 || fname.iter().any(|&b| b < 0x20 || b > 0x7e) {
                        valid_entry = false;
                        break;
                    }
                    if fname == b"block" && ftype == 0x0A {
                        let size = match r.read_packvarint() {
                            Some(s) => s,
                            None => {
                                valid_entry = false;
                                break;
                            }
                        };
                        if size > 1024 * 1024 || r.pos + size > r.data.len() {
                            valid_entry = false;
                            break;
                        }
                        block_data = r.data[r.pos..r.pos + size].to_vec();
                        r.pos += size;
                    } else if fname == b"txs" && ftype == 0x0A {
                        let size = match r.read_packvarint() {
                            Some(s) => s,
                            None => {
                                valid_entry = false;
                                break;
                            }
                        };
                        if size > 1024 * 1024 || r.pos + size > r.data.len() {
                            valid_entry = false;
                            break;
                        }
                        txs_data = r.data[r.pos..r.pos + size].to_vec();
                        r.pos += size;
                    } else {
                        if r.skip_kv_value(ftype).is_none() {
                            valid_entry = false;
                            break;
                        }
                    }
                }
                if !valid_entry {
                    break;
                }
                if !block_data.is_empty() {
                    entries.push(BlockCompleteEntry {
                        block: block_data,
                        txs: if txs_data.is_empty() { Vec::new() } else { vec![txs_data] },
                    });
                }
            }
            break;
        } else {
            if r.skip_kv_value(ftype).is_none() {
                break;
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_varint_reader() {
        let mut data = Vec::new();
        write_varint(&mut data, 0);
        write_varint(&mut data, 1);
        write_varint(&mut data, 128);
        write_varint(&mut data, 123456);
        let mut r = VarintReader::new(&data);
        assert_eq!(r.read_varint_u64(), Some(0));
        assert_eq!(r.read_varint_u64(), Some(1));
        assert_eq!(r.read_varint_u64(), Some(128));
        assert_eq!(r.read_varint_u64(), Some(123456));
    }
}