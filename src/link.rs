// SPDX-License-Identifier: MPL-2.0

use crate::packet::ETHERTYPE;
use std::{
    ffi::CString,
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

pub struct Link {
    pub name: String,
    fd: OwnedFd,
    index: i32,
    pub mac: [u8; 6],
}

impl Link {
    pub fn open(interface: &str) -> io::Result<Self> {
        if interface.is_empty() || interface.contains('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface",
            ));
        }
        let name = CString::new(interface)?;
        // SAFETY: name is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let base = format!("/sys/class/net/{interface}");
        if fs::read_to_string(format!("{base}/type"))?.trim() != "1" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Ethernet interface required",
            ));
        }
        let text = fs::read_to_string(format!("{base}/address"))?;
        let mut mac = [0; 6];
        let mut parts = text.trim().split(':');
        for byte in &mut mac {
            *byte = parts
                .next()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid MAC"))?;
        }
        if parts.next().is_some() || mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid MAC"));
        }
        // SAFETY: socket arguments are Linux AF_PACKET constants.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                i32::from(ETHERTYPE.to_be()),
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a newly created, valid, uniquely owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let link = Self {
            name: interface.to_owned(),
            fd,
            index: index as i32,
            mac,
        };
        let addr = link.address([0; 6]);
        // SAFETY: addr is initialized and valid for the supplied length.
        let result = unsafe {
            libc::bind(
                link.fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(link)
    }

    fn address(&self, dst: [u8; 6]) -> libc::sockaddr_ll {
        let mut addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: ETHERTYPE.to_be(),
            sll_ifindex: self.index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [0; 8],
        };
        addr.sll_addr[..6].copy_from_slice(&dst);
        addr
    }

    pub fn send(&self, dst: [u8; 6], frame: &[u8]) -> io::Result<()> {
        let addr = self.address(dst);
        // SAFETY: frame and addr remain valid for the duration of sendto.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&addr as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n as usize != frame.len() {
            Err(io::Error::new(io::ErrorKind::WriteZero, "short frame send"))
        } else {
            Ok(())
        }
    }

    pub fn receive(&self, buf: &mut [u8], timeout: Option<Duration>) -> io::Result<Option<usize>> {
        let ms = timeout.map_or(-1, |d| d.as_millis().clamp(1, i32::MAX as u128) as i32);
        let mut poll = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, ms) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            return Ok(None);
        }
        if poll.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        if poll.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(io::Error::from_raw_os_error(libc::ENETDOWN));
        }
        // SAFETY: buf is writable for its length; recv cannot write beyond it.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        Ok((n as usize <= buf.len()).then_some(n as usize))
    }
}
