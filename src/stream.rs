use std::io::{self, Read, Write};

use crate::conn::ConnIo;
use crate::error::Error;

/// A borrowed TLS connection and socket, in the shape of rustls's `Stream`.
pub struct Stream<'a, C, T> {
    pub conn: &'a mut C,
    pub sock: &'a mut T,
}

impl<'a, C, T> Stream<'a, C, T> {
    pub fn new(conn: &'a mut C, sock: &'a mut T) -> Self {
        Self { conn, sock }
    }
}

/// An owned TLS connection and socket, in the shape of rustls's `StreamOwned`.
pub struct StreamOwned<C, T> {
    pub conn: C,
    pub sock: T,
}

impl<C, T> StreamOwned<C, T> {
    pub fn new(conn: C, sock: T) -> Self {
        Self { conn, sock }
    }

    pub fn get_ref(&self) -> (&C, &T) {
        (&self.conn, &self.sock)
    }

    pub fn get_mut(&mut self) -> (&mut C, &mut T) {
        (&mut self.conn, &mut self.sock)
    }
}

fn drive_read<C: ConnIo, T: Read + Write>(
    conn: &mut C,
    sock: &mut T,
    buf: &mut [u8],
) -> io::Result<usize> {
    while conn.plaintext_len() == 0 {
        if conn.peer_closed() {
            return Ok(0);
        }
        while conn.wants_write() {
            if conn.write_tls(sock)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_tls wrote zero bytes",
                ));
            }
        }
        if !conn.wants_read() {
            return Ok(0);
        }
        let n = conn.read_tls(sock)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "socket closed before a TLS close_notify",
            ));
        }
        conn.process_new_packets()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    }
    conn.read_plaintext(buf)
}

fn drive_write<C: ConnIo, T: Read + Write>(
    conn: &mut C,
    sock: &mut T,
    buf: &[u8],
) -> io::Result<usize> {
    let n = conn.write_plaintext(buf)?;
    loop {
        let handshaking = conn.is_handshaking();
        while conn.wants_write() {
            if conn.write_tls(sock)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_tls wrote zero bytes",
                ));
            }
        }
        if !handshaking {
            return Ok(n);
        }
        if !conn.wants_read() {
            return Ok(n);
        }
        let read = conn.read_tls(sock)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "socket closed during the TLS handshake",
            ));
        }
        conn.process_new_packets()
            .map_err(|err: Error| io::Error::new(io::ErrorKind::InvalidData, err))?;
    }
}

impl<C: ConnIo, T: Read + Write> Read for Stream<'_, C, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        drive_read(self.conn, self.sock, buf)
    }
}

impl<C: ConnIo, T: Read + Write> Write for Stream<'_, C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        drive_write(self.conn, self.sock, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(self.sock)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_tls wrote zero bytes",
                ));
            }
        }
        self.sock.flush()
    }
}

impl<C: ConnIo, T: Read + Write> Read for StreamOwned<C, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        drive_read(&mut self.conn, &mut self.sock, buf)
    }
}

impl<C: ConnIo, T: Read + Write> Write for StreamOwned<C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        drive_write(&mut self.conn, &mut self.sock, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.sock)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_tls wrote zero bytes",
                ));
            }
        }
        self.sock.flush()
    }
}
