//! A minimal built-in VNC (RFB 3.8) server that displays a virtio-gpu framebuffer.
//!
//! SCOPE: server side of RFB 3.8 with Security=None and Raw encoding, enough for common clients
//! (vncviewer, TigerVNC, noVNC). It reads the shared framebuffer (BGRA) the GPU core publishes and
//! sends full-frame updates on client request. This is the "see the screen" backend for the pc path
//! (OVMF GOP / Linux console on virtio-gpu) and the microvm virtio-gpu.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::virtio_gpu::SharedFb;

/// Start a VNC server on `listen` (e.g. "0.0.0.0:5900") serving `fb`. Returns once the listener is bound.
pub fn spawn(listen: &str, fb: SharedFb) -> std::io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(listen)?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let fb = fb.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = serve(s, fb) {
                            tracing::debug!(err = %e, "vnc client disconnected");
                        }
                    });
                }
                Err(e) => tracing::warn!(err = %e, "vnc accept failed"),
            }
        }
    });
    Ok(addr)
}

fn serve(mut s: TcpStream, fb: SharedFb) -> std::io::Result<()> {
    // --- ProtocolVersion: offer 3.8 ---
    s.write_all(b"RFB 003.008\n")?;
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver)?; // client version, ignored (we assume 3.8 semantics)

    // --- Security: single type = None (1) ---
    s.write_all(&[1, 1])?; // number-of-types=1, type=1 (None)
    let mut chosen = [0u8; 1];
    s.read_exact(&mut chosen)?; // client's chosen security type

    // --- SecurityResult: OK ---
    s.write_all(&0u32.to_be_bytes())?;

    // --- ClientInit: shared-flag (1 byte) ---
    let mut shared = [0u8; 1];
    s.read_exact(&mut shared)?;

    // --- ServerInit: width, height, pixel-format(16), name ---
    let (w, h) = {
        let fb = fb.lock().unwrap();
        (fb.width.max(1), fb.height.max(1))
    };
    s.write_all(&(w as u16).to_be_bytes())?;
    s.write_all(&(h as u16).to_be_bytes())?;
    // PIXEL_FORMAT: bpp=32, depth=24, big-endian=0, true-colour=1, rmax/gmax/bmax=255,
    // rshift=16, gshift=8, bshift=0. This is what our BGRA buffer maps to when read as
    // little-endian 32-bit 0xAARRGGBB (R at bits 16-23, G 8-15, B 0-7).
    s.write_all(&[32, 24, 0, 1])?;
    s.write_all(&[0, 255, 0, 255, 0, 255])?; // rmax,gmax,bmax
    s.write_all(&[16, 8, 0])?; // rshift,gshift,bshift
    s.write_all(&[0, 0, 0])?; // padding
    let name = b"easyemu";
    s.write_all(&(name.len() as u32).to_be_bytes())?;
    s.write_all(name)?;

    // --- Client message loop ---
    loop {
        let mut mtype = [0u8; 1];
        if s.read_exact(&mut mtype).is_err() { return Ok(()); }
        match mtype[0] {
            0 => {
                // SetPixelFormat: 3 pad + 16-byte PIXEL_FORMAT. We ignore it (we already sent ours and
                // clients that need a different format usually accept ours for true-colour 32bpp).
                let mut buf = [0u8; 3 + 16];
                s.read_exact(&mut buf)?;
            }
            2 => {
                // SetEncodings: 1 pad + u16 count + count*u32. We only support Raw, so ignore.
                let mut p = [0u8; 1];
                s.read_exact(&mut p)?;
                let mut c = [0u8; 2];
                s.read_exact(&mut c)?;
                let n = u16::from_be_bytes(c) as usize;
                let mut enc = vec![0u8; n * 4];
                s.read_exact(&mut enc)?;
            }
            3 => {
                // FramebufferUpdateRequest: incremental(1), x(2), y(2), w(2), h(2).
                let mut req = [0u8; 9];
                s.read_exact(&mut req)?;
                // We always send a full-frame Raw update regardless of the requested rect (simple and
                // correct: the client clips).
                send_framebuffer(&mut s, &fb)?;
            }
            4 => {
                // KeyEvent: down(1) pad(2) key(4). Ignored (no input injection yet).
                let mut k = [0u8; 7];
                s.read_exact(&mut k)?;
            }
            5 => {
                // PointerEvent: button(1) x(2) y(2). Ignored.
                let mut p = [0u8; 5];
                s.read_exact(&mut p)?;
            }
            6 => {
                // ClientCutText: 3 pad + u32 len + text. Ignore.
                let mut h = [0u8; 7];
                s.read_exact(&mut h)?;
                let n = u32::from_be_bytes([h[3], h[4], h[5], h[6]]) as usize;
                let mut t = vec![0u8; n];
                s.read_exact(&mut t)?;
            }
            _ => return Ok(()), // unknown -> drop
        }
    }
}

fn send_framebuffer(s: &mut TcpStream, fb: &SharedFb) -> std::io::Result<()> {
    let (pixels, w, h) = {
        let fb = fb.lock().unwrap();
        (fb.pixels.clone(), fb.width, fb.height)
    };
    // FramebufferUpdate: msg-type=0, pad, number-of-rectangles=1.
    s.write_all(&[0u8, 0, 0, 1])?;
    // Rectangle: x, y, w, h, encoding-type=0 (Raw).
    s.write_all(&0u16.to_be_bytes())?;
    s.write_all(&0u16.to_be_bytes())?;
    s.write_all(&(w as u16).to_be_bytes())?;
    s.write_all(&(h as u16).to_be_bytes())?;
    s.write_all(&0i32.to_be_bytes())?;
    // Raw pixel data in the pixel format we declared: 32bpp, little-endian 0xAARRGGBB. Our buffer is
    // BGRA byte order (B,G,R,A), which as LE u32 is 0xAARRGGBB -> matches rshift16/gshift8/bshift0. So
    // we can send it verbatim, padded/truncated to w*h*4.
    let need = (w as usize) * (h as usize) * 4;
    if pixels.len() >= need {
        s.write_all(&pixels[..need])?;
    } else {
        // Fill missing with black.
        s.write_all(&pixels)?;
        let mut pad = vec![0u8; need - pixels.len()];
        s.write_all(&pad)?;
        pad.clear();
    }
    s.flush()
}
