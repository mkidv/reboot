// SPDX-License-Identifier: MIT

//! HTTP Range streaming `RimRead` and reproducible `rimgen` USB synthesis tests.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;

use reboot_core::arch::TargetArch;
use reboot_core::discovery::extract_el_torito_efi_payload;
use reboot_core::http_range::{
    HttpRangeError, HttpRangeOptions, HttpRangeRimRead, RangeTransport, RemoteResourceMeta,
};
use reboot_core::rescue::check_partition_readonly;
use rimdisk::{DiskSession, SessionMode};
use rimfs::FsTreeInjector;
use rimfs::core::resolver::{FileAttributes, FsNode};
use rimgen::builder::build_on_io;
use rimgen::guid::{GuidGenerator, SeededGuidGenerator};
use rimgen::layout::{Filesystem, Layout, Partition, PartitionKind};
use rimio::prelude::*;

fn synthetic_efi_pe(arch: TargetArch, marker: &[u8]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let total_len = pe_offset + 4 + 20 + 128 + marker.len();
    let mut buf = vec![0u8; total_len];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    buf[pe_offset + 4..pe_offset + 6].copy_from_slice(&arch.pe_machine().to_le_bytes());
    let opt = pe_offset + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes());
    let payload_off = pe_offset + 4 + 20 + 128;
    buf[payload_off..payload_off + marker.len()].copy_from_slice(marker);
    buf
}

fn build_8mib_el_torito_iso(efi_payload: Vec<u8>) -> Vec<u8> {
    let iso_size = 8 * 1024 * 1024usize;
    let mut iso_meta = rimfs::iso::IsoMeta::new(iso_size as u64, Some("HTTP_ISO")).unwrap();
    iso_meta.boot_efi = Some(efi_payload);

    let mut iso_buf = vec![0u8; iso_size];
    let mut iso_io = MemRimIO::new(&mut iso_buf);
    let mut tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::new_file(
            "HELLO.TXT",
            b"streamed-over-http-range!".to_vec(),
        )],
    };
    rimfs::iso::IsoInjector::new(&mut iso_io, &iso_meta)
        .unwrap()
        .inject_tree(&mut tree)
        .unwrap();
    iso_buf
}

struct StdHttpRangeTransport {
    addr: SocketAddr,
    path: String,
}

impl RangeTransport for StdHttpRangeTransport {
    fn probe_meta(&mut self) -> Result<RemoteResourceMeta, HttpRangeError> {
        let mut stream =
            TcpStream::connect(self.addr).map_err(|_| HttpRangeError::Transient("connect"))?;
        write!(
            stream,
            "HEAD {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            self.path
        )
        .map_err(|_| HttpRangeError::Transient("write"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|_| HttpRangeError::Transient("read"))?;
        if !status_line.contains("200") {
            return Err(HttpRangeError::Fatal("HEAD failed"));
        }

        let mut content_length = 0u64;
        let mut accept_ranges = false;
        let mut etag = None;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|_| HttpRangeError::Transient("read"))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                match k.as_str() {
                    "content-length" => content_length = v.parse().unwrap_or(0),
                    "accept-ranges" => accept_ranges = v.eq_ignore_ascii_case("bytes"),
                    "etag" => etag = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        Ok(RemoteResourceMeta {
            content_length,
            accept_ranges,
            etag,
        })
    }

    fn fetch_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
        expected_etag: Option<&str>,
    ) -> Result<Vec<u8>, HttpRangeError> {
        let mut stream =
            TcpStream::connect(self.addr).map_err(|_| HttpRangeError::Transient("connect"))?;
        write!(
            stream,
            "GET {} HTTP/1.1\r\nHost: localhost\r\nRange: bytes={}-{}\r\nConnection: close\r\n\r\n",
            self.path, start, end_inclusive
        )
        .map_err(|_| HttpRangeError::Transient("write"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|_| HttpRangeError::Transient("read"))?;
        if status_line.contains(" 200 ") {
            return Err(HttpRangeError::RangeNotSupported);
        }
        if !status_line.contains(" 206 ") {
            return Err(HttpRangeError::Fatal("Expected 206 Partial Content"));
        }

        let mut response_etag = None;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|_| HttpRangeError::Transient("read"))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("etag")
            {
                response_etag = Some(v.trim().to_string());
            }
        }

        if let (Some(exp), Some(got)) = (expected_etag, response_etag.as_deref())
            && exp != got
        {
            return Err(HttpRangeError::MediaChanged);
        }

        let mut body = Vec::new();
        reader
            .read_to_end(&mut body)
            .map_err(|_| HttpRangeError::Transient("read body"))?;
        Ok(body)
    }
}

fn spawn_range_server(data: Arc<Vec<u8>>) -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        continue;
                    }
                    let is_head = req_line.starts_with("HEAD ");
                    let mut range_hdr = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("range")
                        {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }

                    if is_head {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                    } else if let Some(rh) = range_hdr
                        && let Some(spec) = rh.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                    {
                        let start: usize = s.parse().unwrap_or(0);
                        let end: usize = e.parse().unwrap_or(data.len() - 1).min(data.len() - 1);
                        let slice = &data[start..=end];
                        let _ = write!(
                            stream,
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            slice.len(),
                            start,
                            end,
                            data.len()
                        );
                        let _ = stream.write_all(slice);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    (addr, stop)
}

#[test]
fn http_range_streams_el_torito_iso_lazily_over_tcp() {
    let efi_stub = synthetic_efi_pe(TargetArch::X86_64, b"HTTP STREAM OK");
    let iso_data = Arc::new(build_8mib_el_torito_iso(efi_stub.clone()));
    let (addr, stop) = spawn_range_server(Arc::clone(&iso_data));

    let transport = StdHttpRangeTransport {
        addr,
        path: "/remote.iso".to_string(),
    };
    let mut http_io = HttpRangeRimRead::open(
        transport,
        HttpRangeOptions {
            block_size: 64 * 1024,
            max_cached_blocks: 8,
            max_retries: 1,
        },
    )
    .unwrap();

    let extracted = extract_el_torito_efi_payload(&mut http_io, TargetArch::X86_64).unwrap();
    assert_eq!(extracted.bytes, efi_stub);
    assert!(http_io.network_bytes_fetched() < 1024 * 1024);
    assert!(http_io.cached_blocks() <= 8);

    let transport2 = StdHttpRangeTransport {
        addr,
        path: "/remote.iso".to_string(),
    };
    let http_io2 = HttpRangeRimRead::open(transport2, HttpRangeOptions::default()).unwrap();
    let mut session =
        DiskSession::from_read(Box::new(http_io2), SessionMode::ReadOnly, Some("iso".into()))
            .unwrap();
    let hello = session.read_file(None, "/HELLO.TXT").unwrap();
    assert_eq!(hello, b"streamed-over-http-range!");

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn http_range_rejects_no_range_and_etag_change() {
    struct MockBadTransport {
        accept_ranges: bool,
        change_etag: bool,
    }
    impl RangeTransport for MockBadTransport {
        fn probe_meta(&mut self) -> Result<RemoteResourceMeta, HttpRangeError> {
            Ok(RemoteResourceMeta {
                content_length: 128 * 1024,
                accept_ranges: self.accept_ranges,
                etag: Some("\"v1\"".to_string()),
            })
        }
        fn fetch_range(
            &mut self,
            _start: u64,
            _end_inclusive: u64,
            _expected_etag: Option<&str>,
        ) -> Result<Vec<u8>, HttpRangeError> {
            if self.change_etag {
                Err(HttpRangeError::MediaChanged)
            } else {
                Err(HttpRangeError::RangeNotSupported)
            }
        }
    }

    let err = HttpRangeRimRead::open(
        MockBadTransport {
            accept_ranges: false,
            change_etag: false,
        },
        HttpRangeOptions::default(),
    )
    .err()
    .unwrap();
    assert_eq!(err, HttpRangeError::RangeNotSupported);

    let mut reader = HttpRangeRimRead::open(
        MockBadTransport {
            accept_ranges: true,
            change_etag: true,
        },
        HttpRangeOptions::default(),
    )
    .unwrap();
    let mut buf = [0u8; 64];
    assert!(reader.read_at(0, &mut buf).is_err());
}

#[test]
fn rimgen_synthesizes_reproducible_reboot_usb_disk() {
    let fake_reboot_efi = synthetic_efi_pe(TargetArch::X86_64, b"REBOOT_USB_OK");
    let mut guid_gen = SeededGuidGenerator::new(0x5245_424F_4F54_0001);

    let esp_tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::Dir {
            name: "EFI".to_string(),
            attr: FileAttributes::new_dir(),
            children: vec![FsNode::Dir {
                name: "BOOT".to_string(),
                attr: FileAttributes::new_dir(),
                children: vec![FsNode::new_file("BOOTX64.EFI", fake_reboot_efi.clone())],
            }],
        }],
    };
    let data_tree = FsNode::Container {
        attr: FileAttributes::new_dir(),
        children: vec![FsNode::Dir {
            name: "ISO".to_string(),
            attr: FileAttributes::new_dir(),
            children: vec![],
        }],
    };

    let esp = Partition::new(
        "REBOOT_ESP",
        PartitionKind::Esp,
        Filesystem::Fat32,
        70_000,
        guid_gen.generate_guid(),
    )
    .with_bootable(true)
    .with_label("REBOOT")
    .with_root(esp_tree);

    let data = Partition::new(
        "ISO_DATA",
        PartitionKind::Data,
        Filesystem::ExFat,
        32_768,
        guid_gen.generate_guid(),
    )
    .with_label("ISOS")
    .with_root(data_tree);

    let mut layout = Layout::new(guid_gen.generate_guid())
        .add_partition(esp)
        .add_partition(data);

    let mut disk_buf = vec![0u8; 64 * 1024 * 1024];
    {
        let mut disk_io = MemRimIO::new(&mut disk_buf);
        let report = build_on_io(&mut layout, &mut disk_io).unwrap();
        assert_eq!(report.partitions.len(), 2);
    }

    let mut session = DiskSession::from_read(
        Box::new(SliceRimIO::new(&disk_buf)),
        SessionMode::ReadOnly,
        None,
    )
    .unwrap();
    let parts = session.summarize_partitions().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].fs_identifier, "FAT32");
    assert_eq!(parts[1].fs_identifier, "ExFAT");

    let efi_back = session.read_file(Some(1), "/EFI/BOOT/BOOTX64.EFI").unwrap();
    assert_eq!(efi_back, fake_reboot_efi);

    assert!(check_partition_readonly(&mut session, Some(1)).unwrap().ok);
    assert!(check_partition_readonly(&mut session, Some(2)).unwrap().ok);
}
