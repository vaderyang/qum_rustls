use crate::error::{Error, Result};

pub(crate) struct Rd<'a> {
    data: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, i: 0 }
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.data[self.i..]
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.i >= self.data.len()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() - self.i < n {
            return Err(Error::Decode("truncated message"));
        }
        let start = self.i;
        self.i += n;
        Ok(&self.data[start..self.i])
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u24(&mut self) -> Result<usize> {
        let b = self.take(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
    }

    pub(crate) fn vec8(&mut self) -> Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    pub(crate) fn vec16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

pub(crate) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_u24(out: &mut Vec<u8>, value: usize) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

pub(crate) fn put_vec8(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    if data.len() > 255 {
        return Err(Error::General("vector exceeds u8 length".into()));
    }
    out.push(data.len() as u8);
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn put_vec16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    if data.len() > u16::MAX as usize {
        return Err(Error::General("vector exceeds u16 length".into()));
    }
    put_u16(out, data.len() as u16);
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn u24_at(data: &[u8]) -> usize {
    ((data[0] as usize) << 16) | ((data[1] as usize) << 8) | (data[2] as usize)
}
