use std::io::Read;

use hashbrown::HashMap;
use icicle_vm::cpu::mem::{IoMemory, MemError, MemResult};

use crate::trace::IoTracerAny;

pub type StreamKey = u64;

#[derive(Debug, Clone, Default)]
pub struct StreamData {
    pub bytes: Vec<u8>,
    pub cursor: u32,
    pub sizes: u32,
}

impl StreamData {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, cursor: 0, sizes: 0 }
    }
}

const VERSION: u8 = 1;
const FILE_HEADER: [u8; 4] = [b'm', b'u', b'l', VERSION];

#[derive(Default)]
pub struct MultiStream {
    pub streams: HashMap<StreamKey, StreamData>,
    pub global: Option<StreamData>,
    pub last_read: Option<StreamKey>,
    pub tracer: Option<Box<dyn IoTracerAny>>,
}

impl std::fmt::Debug for MultiStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiStream")
            .field("streams", &self.streams)
            .field("global", &self.global)
            .field("last_read", &self.last_read)
            .field("tracer", &self.tracer.is_some())
            .finish()
    }
}

impl Clone for MultiStream {
    fn clone(&self) -> Self {
        Self {
            streams: self.streams.clone(),
            global: self.global.clone(),
            last_read: self.last_read,
            tracer: self.tracer.as_ref().map(|x| x.dyn_clone()),
        }
    }

    fn clone_from(&mut self, source: &Self) {
        for (addr, stream) in &mut self.streams {
            if !source.streams.contains_key(addr) {
                stream.bytes.clear();
                stream.cursor = 0;
                stream.sizes = 0;
            }
        }
        for (addr, stream) in &source.streams {
            let dst = self.streams.entry(*addr).or_default();
            dst.clone_from(stream);
        }
        self.global.clone_from(&source.global);
        self.last_read = source.last_read;
        self.tracer = source.tracer.as_ref().map(|x| x.dyn_clone());
    }
}

impl MultiStream {
    pub fn from_path(path: &std::path::Path) -> anyhow::Result<Self> {
        let buf = std::fs::read(path)?;
        Ok(Self::from_bytes(&buf).unwrap_or_else(|| Self::from_raw_bytes(buf)))
    }

    pub fn from_raw_bytes(bytes: Vec<u8>) -> Self {
        Self {
            streams: HashMap::new(),
            global: Some(StreamData::new(bytes)),
            last_read: None,
            tracer: None,
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        use byteorder::{ReadBytesExt, LE};

        let mut reader = std::io::Cursor::new(buf);
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).ok()?;
        if magic != FILE_HEADER {
            return None;
        }

        let num_mmio = reader.read_u32::<LE>().ok()?;
        let mut headers = Vec::with_capacity(num_mmio as usize);
        for _ in 0..num_mmio {
            let addr = reader.read_u64::<LE>().ok()?;
            let len = reader.read_u64::<LE>().ok()?;
            headers.push((addr, len));
        }

        let mut streams = HashMap::new();
        for (addr, len) in headers {
            let mut data = vec![0; len as usize];
            reader.read_exact(&mut data).ok()?;
            streams.insert(addr, StreamData::new(data));
        }

        Some(Self { streams, global: None, last_read: None, tracer: None })
    }

    pub fn next_bytes(&mut self, addr: StreamKey, size: usize) -> Option<&[u8]> {
        self.last_read = Some(addr);
        let stream = if let Some(stream) = self.streams.get_mut(&addr) {
            stream
        }
        else {
            self.global.as_mut()?
        };
        let buf = stream.bytes.get(stream.cursor as usize..stream.cursor as usize + size)?;
        if let Some(tracer) = self.tracer.as_mut() {
            tracer.read(addr, buf);
        }
        stream.sizes |= size as u32;
        stream.cursor += size as u32;
        Some(buf)
    }

    pub fn total_bytes(&self) -> usize {
        self.streams.values().map(|x| x.bytes.len()).sum::<usize>()
            + self.global.as_ref().map(|x| x.bytes.len()).unwrap_or(0)
    }

    pub fn bytes_read(&self) -> usize {
        self.streams.values().map(|x| x.cursor as usize).sum::<usize>()
            + self.global.as_ref().map(|x| x.cursor as usize).unwrap_or(0)
    }

    pub fn snapshot_cursors(&self) -> Vec<(StreamKey, u32)> {
        self.streams.iter().map(|(key, value)| (*key, value.cursor)).collect()
    }

    pub fn restore_cursors(&mut self, snapshot: &Vec<(StreamKey, u32)>) {
        snapshot
            .iter()
            .for_each(|(key, cursor)| self.streams.get_mut(key).unwrap().cursor = *cursor);
    }
}

struct MultiStreamSnapshot {
    cursors: Vec<(StreamKey, u32)>,
    global_cursor: Option<u32>,
    tracer: Option<Box<dyn std::any::Any>>,
}

impl IoMemory for MultiStream {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> MemResult<()> {
        let data = self.next_bytes(addr, buf.len()).ok_or(MemError::ReadWatch)?;
        buf.copy_from_slice(data);
        Ok(())
    }

    fn write(&mut self, _addr: u64, _value: &[u8]) -> MemResult<()> {
        Ok(())
    }

    fn snapshot(&mut self) -> Box<dyn std::any::Any> {
        let cursors: Vec<_> = self.streams.iter().map(|(k, v)| (*k, v.cursor)).collect();
        let global_cursor = self.global.as_ref().map(|x| x.cursor);
        let tracer = self.tracer.as_ref().map(|x| x.snapshot());
        Box::new(MultiStreamSnapshot { cursors, global_cursor, tracer })
    }

    fn restore(&mut self, snapshot: &Box<dyn std::any::Any>) {
        let snapshot = snapshot.downcast_ref::<MultiStreamSnapshot>().unwrap();
        for (addr, cursor) in &snapshot.cursors {
            self.streams.get_mut(addr).unwrap().cursor = *cursor;
        }
        if let (Some(global), Some(cursor)) = (self.global.as_mut(), snapshot.global_cursor) {
            global.cursor = cursor;
        }
        if let Some(tracer) = self.tracer.as_mut() {
            tracer.restore(snapshot.tracer.as_ref().unwrap());
        }
    }
}
