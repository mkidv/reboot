// SPDX-License-Identifier: MIT

//! UEFI `EFI_HTTP_PROTOCOL` `RangeTransport` implementation for `HttpRangeRimRead`.
//!
//! Creates a child `HttpProtocol` instance via `HttpProtocol::SERVICE_BINDING_GUID`,
//! configures IPv4 HTTP/1.1, performs `HEAD` and `GET` (`Range: bytes=start-end`) requests,
//! enforces `206 Partial Content` and `ETag` stability, and destroys the child handle on `Drop`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use reboot_core::http_range::{HttpRangeError, RangeTransport, RemoteResourceMeta};
use uefi::boot::{
    EventType, OpenProtocolAttributes, OpenProtocolParams, SearchType, Tpl, close_event,
    create_event, image_handle, locate_handle_buffer, wait_for_event,
};
use uefi::{Handle, Status};
use uefi_raw::Boolean;
use uefi_raw::protocol::driver::ServiceBindingProtocol;
use uefi_raw::protocol::network::http::{
    HttpAccessPoint, HttpConfigData, HttpHeader, HttpMessage, HttpMethod, HttpProtocol,
    HttpRequestData, HttpRequestOrResponse, HttpResponseData, HttpStatusCode, HttpToken,
    HttpV4AccessPoint, HttpVersion,
};

/// Returns `true` if the active UEFI firmware exposes `EFI_HTTP_SERVICE_BINDING_PROTOCOL`.
pub fn firmware_supports_http() -> bool {
    locate_handle_buffer(SearchType::ByProtocol(&HttpProtocol::SERVICE_BINDING_GUID))
        .map(|h| !h.is_empty())
        .unwrap_or(false)
}

/// Live UEFI `EFI_HTTP_PROTOCOL` implementation of [`RangeTransport`].
pub struct UefiHttpRangeTransport {
    url_utf16: Vec<u16>,
    host_cstr: Vec<u8>,
    sb_ptr: *mut ServiceBindingProtocol,
    child_handle: Handle,
    http_ptr: *mut HttpProtocol,
}

impl UefiHttpRangeTransport {
    /// Opens and configures an IPv4 HTTP/1.1 UEFI client handle for `url`.
    pub fn connect(url: &str) -> Result<Self, HttpRangeError> {
        let host = extract_host_from_url(url)
            .ok_or(HttpRangeError::Fatal("Invalid HTTP URL (missing host)"))?;
        let mut host_cstr = host.as_bytes().to_vec();
        host_cstr.push(0);

        let mut url_utf16: Vec<u16> = url.encode_utf16().collect();
        url_utf16.push(0);

        let handles = locate_handle_buffer(SearchType::ByProtocol(
            &HttpProtocol::SERVICE_BINDING_GUID,
        ))
        .map_err(|_| HttpRangeError::Fatal("No UEFI HTTP ServiceBinding handle found"))?;
        let &sb_handle = handles
            .first()
            .ok_or(HttpRangeError::Fatal("Empty UEFI HTTP ServiceBinding list"))?;

        let bt = uefi::table::system_table_raw()
            .ok_or(HttpRangeError::Fatal("Missing UEFI SystemTable"))?;
        let boot_services = unsafe { &*bt.as_ref().boot_services };

        let mut sb_iface: *mut c_void = ptr::null_mut();
        let st = unsafe {
            (boot_services.open_protocol)(
                sb_handle.as_ptr(),
                &HttpProtocol::SERVICE_BINDING_GUID,
                &mut sb_iface,
                image_handle().as_ptr(),
                ptr::null_mut(),
                OpenProtocolAttributes::GetProtocol as u32,
            )
        };
        if st != Status::SUCCESS || sb_iface.is_null() {
            return Err(HttpRangeError::Fatal("Failed to open HTTP ServiceBinding"));
        }
        let sb_ptr = sb_iface as *mut ServiceBindingProtocol;

        let mut raw_child: uefi_raw::Handle = ptr::null_mut();
        let st = unsafe { ((*sb_ptr).create_child)(sb_ptr, &mut raw_child) };
        let Some(child_handle) = (unsafe { Handle::from_ptr(raw_child) }) else {
            return Err(HttpRangeError::Fatal("HTTP create_child failed"));
        };
        if st != Status::SUCCESS {
            return Err(HttpRangeError::Fatal("HTTP create_child failed"));
        }

        let mut http_iface: *mut c_void = ptr::null_mut();
        let st = unsafe {
            (boot_services.open_protocol)(
                child_handle.as_ptr(),
                &HttpProtocol::GUID,
                &mut http_iface,
                image_handle().as_ptr(),
                ptr::null_mut(),
                OpenProtocolAttributes::GetProtocol as u32,
            )
        };
        if st != Status::SUCCESS || http_iface.is_null() {
            unsafe {
                let _ = ((*sb_ptr).destroy_child)(sb_ptr, child_handle.as_ptr());
            }
            return Err(HttpRangeError::Fatal("Failed to open HttpProtocol on child"));
        }
        let http_ptr = http_iface as *mut HttpProtocol;

        // Configure IPv4 HTTP/1.1 with default DHCP/interface address and 15s timeout
        let v4_node = HttpV4AccessPoint {
            use_default_addr: Boolean::TRUE,
            ..Default::default()
        };
        let cfg = HttpConfigData {
            http_version: HttpVersion::HTTP_VERSION_11,
            time_out_millisec: 15_000,
            local_addr_is_ipv6: Boolean::FALSE,
            access_point: HttpAccessPoint {
                ipv4_node: &v4_node,
            },
        };

        let st = unsafe { ((*http_ptr).configure)(http_ptr, &cfg) };
        if st != Status::SUCCESS {
            unsafe {
                let _ = ((*sb_ptr).destroy_child)(sb_ptr, child_handle.as_ptr());
            }
            return Err(HttpRangeError::Fatal("HTTP configure failed"));
        }

        // Silence unused OpenProtocolParams import if not needed
        let _ = OpenProtocolParams {
            handle: child_handle,
            agent: image_handle(),
            controller: None,
        };

        Ok(Self {
            url_utf16,
            host_cstr,
            sb_ptr,
            child_handle,
            http_ptr,
        })
    }

    fn execute_request(
        &mut self,
        method: HttpMethod,
        range_header: Option<&str>,
        read_body_len: usize,
    ) -> Result<(HttpStatusCode, Vec<(String, String)>, Vec<u8>), HttpRangeError> {
        let req_data = HttpRequestData {
            method,
            url: self.url_utf16.as_ptr(),
        };

        let host_name = b"Host\0";
        let range_name = b"Range\0";
        let mut range_val_cstr = Vec::new();
        let mut headers = vec![HttpHeader {
            field_name: host_name.as_ptr() as *mut u8,
            field_value: self.host_cstr.as_ptr() as *mut u8,
        }];
        if let Some(rh) = range_header {
            range_val_cstr.extend_from_slice(rh.as_bytes());
            range_val_cstr.push(0);
            headers.push(HttpHeader {
                field_name: range_name.as_ptr() as *mut u8,
                field_value: range_val_cstr.as_mut_ptr(),
            });
        }

        let mut req_msg = HttpMessage {
            data: HttpRequestOrResponse { request: &req_data },
            header_count: headers.len(),
            header: headers.as_mut_ptr(),
            body_length: 0,
            body: ptr::null_mut(),
        };

        let req_ev = unsafe { create_event(EventType::empty(), Tpl::CALLBACK, None, None) }
            .map_err(|_| HttpRangeError::Fatal("Failed to create HTTP request event"))?;
        let mut req_token = HttpToken {
            event: req_ev.as_ptr(),
            status: Status::NOT_READY,
            message: &mut req_msg,
        };

        let st = unsafe { ((*self.http_ptr).request)(self.http_ptr, &mut req_token) };
        if st != Status::SUCCESS {
            let _ = close_event(req_ev);
            return Err(HttpRangeError::Transient("UEFI HTTP request failed"));
        }
        let mut evs = [req_ev];
        let _ = wait_for_event(&mut evs);
        let [req_ev] = evs;
        let _ = close_event(req_ev);
        if req_token.status != Status::SUCCESS {
            return Err(HttpRangeError::Transient("UEFI HTTP request token error"));
        }

        // Receive response headers + first body chunk
        let mut body_buf = vec![0u8; read_body_len.max(1)];
        let resp_data = HttpResponseData::default();
        let mut resp_msg = HttpMessage {
            data: HttpRequestOrResponse {
                response: &resp_data,
            },
            header_count: 0,
            header: ptr::null_mut(),
            body_length: read_body_len,
            body: if read_body_len > 0 {
                body_buf.as_mut_ptr().cast()
            } else {
                ptr::null_mut()
            },
        };

        let resp_ev = unsafe { create_event(EventType::empty(), Tpl::CALLBACK, None, None) }
            .map_err(|_| HttpRangeError::Fatal("Failed to create HTTP response event"))?;
        let mut resp_token = HttpToken {
            event: resp_ev.as_ptr(),
            status: Status::NOT_READY,
            message: &mut resp_msg,
        };

        let st = unsafe { ((*self.http_ptr).response)(self.http_ptr, &mut resp_token) };
        if st != Status::SUCCESS {
            let _ = close_event(resp_ev);
            return Err(HttpRangeError::Transient("UEFI HTTP response failed"));
        }
        let mut evs = [resp_ev];
        let _ = wait_for_event(&mut evs);
        let [resp_ev] = evs;
        let _ = close_event(resp_ev);
        if resp_token.status != Status::SUCCESS {
            return Err(HttpRangeError::Transient("UEFI HTTP response token error"));
        }

        let mut parsed_headers = Vec::new();
        if !resp_msg.header.is_null() && resp_msg.header_count > 0 {
            let hdr_slice =
                unsafe { core::slice::from_raw_parts(resp_msg.header, resp_msg.header_count) };
            for h in hdr_slice {
                let k = cstr8_to_string(h.field_name);
                let v = cstr8_to_string(h.field_value);
                parsed_headers.push((k, v));
            }
        }

        let mut out_body = Vec::with_capacity(read_body_len);
        if read_body_len > 0 {
            let got = resp_msg.body_length.min(body_buf.len());
            out_body.extend_from_slice(&body_buf[..got]);
        }

        Ok((resp_data.status_code, parsed_headers, out_body))
    }
}

impl RangeTransport for UefiHttpRangeTransport {
    fn probe_meta(&mut self) -> Result<RemoteResourceMeta, HttpRangeError> {
        let (code, headers, _) = self.execute_request(HttpMethod::HEAD, None, 0)?;
        if code != HttpStatusCode::STATUS_200_OK {
            return Err(HttpRangeError::Fatal("HTTP HEAD did not return 200 OK"));
        }

        let mut content_length = 0u64;
        let mut accept_ranges = false;
        let mut etag = None;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("accept-ranges") {
                accept_ranges = v.trim().eq_ignore_ascii_case("bytes");
            } else if k.eq_ignore_ascii_case("etag") {
                etag = Some(v.trim().to_string());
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
        let expected_len = (end_inclusive - start + 1) as usize;
        let range_hdr = format!("bytes={}-{}", start, end_inclusive);
        let (code, headers, body) =
            self.execute_request(HttpMethod::GET, Some(&range_hdr), expected_len)?;

        if code == HttpStatusCode::STATUS_200_OK {
            return Err(HttpRangeError::RangeNotSupported);
        }
        if code != HttpStatusCode::STATUS_206_PARTIAL_CONTENT {
            return Err(HttpRangeError::Fatal("Expected HTTP 206 Partial Content"));
        }

        if let Some(exp) = expected_etag {
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("etag") && v.trim() != exp {
                    return Err(HttpRangeError::MediaChanged);
                }
            }
        }

        Ok(body)
    }
}

impl Drop for UefiHttpRangeTransport {
    fn drop(&mut self) {
        unsafe {
            let _ = ((*self.sb_ptr).destroy_child)(self.sb_ptr, self.child_handle.as_ptr());
        }
    }
}

fn extract_host_from_url(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    if host_port.is_empty() {
        None
    } else {
        Some(host_port)
    }
}

fn cstr8_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let mut i = 0usize;
    while i < 1024 {
        let b = unsafe { *ptr.add(i) };
        if b == 0 {
            break;
        }
        bytes.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
