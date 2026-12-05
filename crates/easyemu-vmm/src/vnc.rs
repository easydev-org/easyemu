//! A minimal built-in VNC (RFB 3.8) server that displays a virtio-gpu framebuffer.
//!
//! SCOPE: server side of RFB 3.8 with Security=None and Raw encoding, enough for common clients
//! (vncviewer, TigerVNC, noVNC). It reads the shared framebuffer (BGRA) the GPU core publishes and
//! sends full-frame updates on client request. This is the "see the screen" backend for the pc path
//! (OVMF GOP / Linux console on virtio-gpu) and the microvm virtio-gpu.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::virtio_gpu::SharedFb;
use crate::virtio_input::InputEvent;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Start a VNC server on `listen` (e.g. "0.0.0.0:5900") serving `fb`. Returns once the listener is bound.
pub fn spawn(listen: &str, fb: SharedFb) -> std::io::Result<std::net::SocketAddr> {
    spawn_with_input(listen, fb, Arc::new(Mutex::new(VecDeque::new())))
}

pub fn spawn_with_input(
    listen: &str,
    fb: SharedFb,
    input: Arc<Mutex<VecDeque<InputEvent>>>,
) -> std::io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(listen)?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let fb = fb.clone();
                    let input = input.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = serve(s, fb, input) {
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

fn serve(
    mut s: TcpStream,
    fb: SharedFb,
    input: Arc<Mutex<VecDeque<InputEvent>>>,
) -> std::io::Result<()> {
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
    // Track the previously reported pointer button mask so a motion event (which arrives with the
    // SAME mask as the last one) does not synthesise spurious press/release for BTN_LEFT.
    let mut prev_buttons: u8 = 0;
    loop {
        let mut mtype = [0u8; 1];
        if s.read_exact(&mut mtype).is_err() {
            return Ok(());
        }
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
                // KeyEvent: down(1) pad(2) key(4) keysym. Map the X11 keysym to a Linux keycode and push
                // a key press/release. (Absolute X11 keysyms map to keycodes; a small table covers the
                // common keys, and printable ASCII maps through the standard layout.)
                let mut k = [0u8; 7];
                s.read_exact(&mut k)?;
                let down = k[0] != 0;
                let keysym = u32::from_be_bytes([k[3], k[4], k[5], k[6]]);
                if let Some(code) = keysym_to_keycode(keysym) {
                    let mut q = input.lock().unwrap();
                    q.push_back(InputEvent::key(code, down));
                    q.push_back(InputEvent::syn());
                    drop(q);
                    crate::wake();
                }
            }
            5 => {
                // PointerEvent: button(1) x(2) y(2). Move the tablet pointer to absolute coords and push
                // button events for the left button (button mask bit0).
                let mut p = [0u8; 5];
                s.read_exact(&mut p)?;
                let button_mask = p[0];
                let (w, h) = {
                    let f = fb.lock().unwrap();
                    (f.width.max(1), f.height.max(1))
                };
                let x = u16::from_be_bytes([p[1], p[2]]) as u32;
                let y = u16::from_be_bytes([p[3], p[4]]) as u32;
                let ax = (x.min(w - 1) * 32767) / (w - 1).max(1);
                let ay = (y.min(h - 1) * 32767) / (h - 1).max(1);
                let mut q = input.lock().unwrap();
                q.push_back(InputEvent::abs(0x00, ax)); // ABS_X
                q.push_back(InputEvent::abs(0x01, ay)); // ABS_Y
                                                        // Emit only button STATE CHANGES. RFB bit0=left, bit1=middle, bit2=right; Linux
                                                        // BTN_LEFT=0x110, BTN_MIDDLE=0x112, BTN_RIGHT=0x111. A pure motion event carries the
                                                        // same mask as before, so nothing is emitted and the guest does not see phantom clicks.
                for (bit, code) in [(1u8, 0x110u16), (2u8, 0x112u16), (4u8, 0x111u16)] {
                    let now = button_mask & bit != 0;
                    let was = prev_buttons & bit != 0;
                    if now != was {
                        q.push_back(InputEvent::key(code, now));
                    }
                }
                prev_buttons = button_mask;
                q.push_back(InputEvent::syn());
                drop(q);
                crate::wake();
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

/// Map an X11 keysym (from an RFB KeyEvent) to a Linux input keycode (input-event-codes.h). Covers
/// printable US ASCII and the common control/arrow keys — enough for a usable desktop.
fn keysym_to_keycode(keysym: u32) -> Option<u16> {
    // = LINUX KEY CODES ARE QWERTY HARDWARE ORDER, NOT ALPHABETICAL ====
    // The letter keycodes are NOT sequential: a=30,b=48,c=46,...,z=44 (the historical AT scancode
    // assignment). Assuming 30+(c-'a') scrambles every letter past 'a'. Use an explicit table.
    let code = match keysym {
        0x61 => 30,
        0x62 => 48,
        0x63 => 46,
        0x64 => 32,
        0x65 => 18,
        0x66 => 33,
        0x67 => 34,
        0x68 => 35,
        0x69 => 23,
        0x6a => 36,
        0x6b => 37,
        0x6c => 38,
        0x6d => 50,
        0x6e => 49,
        0x6f => 24,
        0x70 => 25,
        0x71 => 16,
        0x72 => 19,
        0x73 => 31,
        0x74 => 20,
        0x75 => 22,
        0x76 => 47,
        0x77 => 17,
        0x78 => 45,
        0x79 => 21,
        0x7a => 44,
        // uppercase keysyms arrive only if the client sends them; map to the same physical key.
        0x41 => 30,
        0x42 => 48,
        0x43 => 46,
        0x44 => 32,
        0x45 => 18,
        0x46 => 33,
        0x47 => 34,
        0x48 => 35,
        0x49 => 23,
        0x4a => 36,
        0x4b => 37,
        0x4c => 38,
        0x4d => 50,
        0x4e => 49,
        0x4f => 24,
        0x50 => 25,
        0x51 => 16,
        0x52 => 19,
        0x53 => 31,
        0x54 => 20,
        0x55 => 22,
        0x56 => 47,
        0x57 => 17,
        0x58 => 45,
        0x59 => 21,
        0x5a => 44,
        // digits 1..9,0 -> KEY_1..KEY_0 = 2..11 (these ARE sequential)
        0x31..=0x39 => 2 + (keysym - 0x31) as u16,
        0x30 => 11,
        // punctuation (US layout)
        0x20 => 57,   // space
        0x0d => 28,   // Return (ASCII CR keysym)
        0xff0d => 28, // XK_Return — what RFB clients actually send for the Enter key
        0xff8d => 96, // XK_KP_Enter (keypad Enter) -> KEY_KPENTER
        0xff0a => 28, // XK_Linefeed
        0x09 => 15,   // Tab (ASCII)
        0xff09 => 15, // XK_Tab
        0x1b => 1,    // Esc (ASCII)
        0xff1b => 1,  // XK_Escape
        0x08 => 14,   // BackSpace (ASCII)
        0xff08 => 14, // XK_BackSpace
        0x2d => 12,   // minus
        0x3d => 13,   // equal
        0x5b => 26,   // bracketleft
        0x5d => 27,   // bracketright
        0x5c => 43,   // backslash
        0x3b => 39,   // semicolon
        0x27 => 40,   // apostrophe
        0x60 => 41,   // grave
        0x2c => 51,   // comma
        0x2e => 52,   // period
        0x2f => 53,   // slash
        // modifiers / editing
        0xffe1 => 42,  // Shift_L
        0xffe2 => 54,  // Shift_R
        0xffe3 => 29,  // Control_L
        0xffe4 => 97,  // Control_R
        0xffe9 => 56,  // Alt_L
        0xffea => 100, // Alt_R
        0xffe5 => 58,  // Caps_Lock
        // Super/Meta (window-manager modifier on almost every Linux desktop). RFB sends Super_L as
        // the "Super_L" keysym; map it to KEY_LEFTMETA. i3/sway/GNOME keybindings are Super-based.
        0xffeb => 125, // Super_L -> KEY_LEFTMETA
        0xffec => 126, // Super_R -> KEY_RIGHTMETA
        0xffe7 => 125, // Meta_L (some clients use this)
        0xffe8 => 126, // Meta_R
        // Function keys F1..F12 -> KEY_F1(59)..KEY_F10(68), F11(87), F12(88)
        0xffbe => 59,
        0xffbf => 60,
        0xffc0 => 61,
        0xffc1 => 62,
        0xffc2 => 63,
        0xffc3 => 64,
        0xffc4 => 65,
        0xffc5 => 66,
        0xffc6 => 67,
        0xffc7 => 68,
        0xffc8 => 87,
        0xffc9 => 88,
        // arrows (keypad-style cursor keys)
        0xff51 => 105, // Left
        0xff52 => 103, // Up
        0xff53 => 106, // Right
        0xff54 => 108, // Down
        0xff50 => 102, // Home
        0xff57 => 107, // End
        0xff55 => 104, // Page_Up
        0xff56 => 109, // Page_Down
        0xffff => 111, // Delete
        _ => return None,
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::keysym_to_keycode;

    #[test]
    fn maps_letters_digits_and_modifiers() {
        assert_eq!(keysym_to_keycode(0x61), Some(30)); // a -> KEY_A
        assert_eq!(keysym_to_keycode(0x7a), Some(44)); // z -> KEY_Z
        assert_eq!(keysym_to_keycode(0x62), Some(48)); // b -> KEY_B (not 31!)
        assert_eq!(keysym_to_keycode(0x31), Some(2)); // 1 -> KEY_1
        assert_eq!(keysym_to_keycode(0x30), Some(11)); // 0 -> KEY_0
        assert_eq!(keysym_to_keycode(0xffe1), Some(42)); // Shift_L
        assert_eq!(keysym_to_keycode(0xffe3), Some(29)); // Control_L
    }

    #[test]
    fn maps_super_and_function_keys_for_desktop_wm() {
        // Super is the WM modifier on i3/sway/GNOME; without it no window action is possible.
        assert_eq!(keysym_to_keycode(0xffeb), Some(125)); // Super_L -> KEY_LEFTMETA
        assert_eq!(keysym_to_keycode(0xffec), Some(126)); // Super_R -> KEY_RIGHTMETA
        assert_eq!(keysym_to_keycode(0xffbe), Some(59)); // F1
        assert_eq!(keysym_to_keycode(0xffc9), Some(88)); // F12
    }

    #[test]
    fn maps_x11_return_and_editing_keys() {
        // RFB clients send XK_Return (0xff0d), not the ASCII CR keysym; both must map to KEY_ENTER(28).
        assert_eq!(keysym_to_keycode(0xff0d), Some(28));
        assert_eq!(keysym_to_keycode(0x0d), Some(28));
        assert_eq!(keysym_to_keycode(0xff8d), Some(96)); // KP_Enter
        assert_eq!(keysym_to_keycode(0xff09), Some(15)); // Tab
        assert_eq!(keysym_to_keycode(0xff08), Some(14)); // BackSpace
        assert_eq!(keysym_to_keycode(0xff1b), Some(1)); // Escape
    }

    #[test]
    fn unknown_keysym_is_none() {
        assert_eq!(keysym_to_keycode(0x0100_0000), None);
    }
}
