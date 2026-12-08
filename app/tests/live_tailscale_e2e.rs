//! Live cross-machine end-to-end test over Tailscale Let's Encrypt HTTPS
//! between an installed `Home Room.app` on another Mac (e.g. Mac mini)
//! and `homeroom-app`'s client subsystem on this Mac.
//!
//! Run explicitly with:
//! `HOMEROOM_E2E_HOST=lexos-mac-mini.tailc5bd94.ts.net STOW_TEST_SANDBOX=off cargo nextest run -p homeroom-app --test live_tailscale_e2e -- --ignored --no-capture`

#![cfg(target_os = "macos")]

use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::future::FutureExt as _;
use homeroom::HostName;
use homeroom::fec::ReassemblyEvent;
use homeroom::protocol::{
    AuthBindingKind, ControlMessage, DEFAULT_WEBTRANSPORT_PORT, DisplayMode, InputEvent,
    PointerButton, SignatureAlgorithm, WEBTRANSPORT_SUBPROTOCOL,
};
use homeroom::rate_control::FeedbackTracker;
use homeroom::session::{
    ClientAuthAssertion, ClientDatagramEvent, ClientSession, ClientSessionConfig,
    SessionTransport as _,
};
use homeroom_app::client::transport::ClientWebTransport;
use homeroom_app::client::video::ClientVideoDecoder;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest as _, Sha256};

/// Deterministic test ES256 private key matching the public key staged into
/// the remote host's `~/Documents/passkeys.json` during the E2E run.
const E2E_SK_BYTES: [u8; 32] = [0x5A; 32];
const E2E_CRED_ID: &[u8] = b"homeroom-live-tailscale-e2e-key";

fn sign_es256_assertion(
    sk: &SigningKey,
    rp_id: &str,
    challenge: &[u8; 32],
    sign_count: u32,
) -> ClientAuthAssertion {
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp_id}"}}"#,
        URL_SAFE_NO_PAD.encode(challenge)
    );
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&Sha256::digest(client_data_json.as_bytes()));
    let sig: Signature = sk.sign(&msg);
    ClientAuthAssertion {
        algorithm: SignatureAlgorithm::Es256,
        credential_id: E2E_CRED_ID.to_vec(),
        authenticator_data: auth_data,
        client_data_json: client_data_json.into_bytes(),
        signature: sig.to_der().as_bytes().to_vec(),
        pq_signature: None,
    }
}

#[test]
#[ignore = "requires live Home Room.app on HOMEROOM_E2E_HOST over Tailscale"]
fn live_tailscale_mac_mini_host_to_macbook_client_hdr_video_and_input_e2e() {
    let host_str = std::env::var("HOMEROOM_E2E_HOST")
        .expect("set HOMEROOM_E2E_HOST=<magicdns-name> to run live cross-machine E2E");
    let host = HostName::parse(&host_str).expect("valid MagicDNS host");
    let port: u16 = std::env::var("HOMEROOM_E2E_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_WEBTRANSPORT_PORT);
    let pixel_width: u32 = std::env::var("HOMEROOM_E2E_WIDTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2560);
    let pixel_height: u32 = std::env::var("HOMEROOM_E2E_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1600);
    let hdr_pq: bool = std::env::var("HOMEROOM_E2E_HDR")
        .ok()
        .is_none_or(|v| v != "0" && v != "false");

    let sk = SigningKey::from_bytes(&E2E_SK_BYTES.into()).expect("valid ES256 key");
    let display = DisplayMode {
        pixel_width,
        pixel_height,
        scale_factor: 2.0,
        refresh_hz: 60,
        hdr_pq,
    };

    futures_lite::future::block_on(async {
        let t0 = Instant::now();
        // 1. Real Tailscale Let's Encrypt TLS (OS root verification, zero cert pinning).
        let transport = ClientWebTransport::connect_host(&host, port)
            .await
            .expect("connect to live Home Room.app over Tailscale HTTPS/WebTransport");
        assert_eq!(
            transport.raw_session().protocol(),
            Some(WEBTRANSPORT_SUBPROTOCOL),
            "Skyzen must negotiate homeroom-v1 subprotocol"
        );
        eprintln!(
            "[E2E] WebTransport connected to {host}:{port} in {:?} (subprotocol={:?})",
            t0.elapsed(),
            transport.raw_session().protocol()
        );

        let mut client = ClientSession::new(
            transport,
            ClientSessionConfig {
                binding_kind: AuthBindingKind::CertBound,
                supported_algorithms: vec![SignatureAlgorithm::Es256],
                display,
                max_reorder_frames: 3,
                cursor_cache_capacity: 16,
            },
        );

        // 2. Real CertBound Passkey wire handshake against remote ~/Documents/passkeys.json.
        let active = client
            .connect_handshake(|rp_id, challenge, allowed| async move {
                assert!(
                    allowed.iter().any(|id| id == E2E_CRED_ID),
                    "host must advertise staged E2E credential"
                );
                Ok(sign_es256_assertion(&sk, &rp_id, &challenge, 1))
            })
            .await
            .expect("Passkey handshake against live Home Room.app");
        assert_eq!(active, display);
        eprintln!(
            "[E2E] Passkey CertBound handshake succeeded in {:?}",
            t0.elapsed()
        );

        // 3. Ping / Pong round-trip over live Control stream.
        client
            .transport_mut()
            .send_control(&ControlMessage::Ping {
                nonce: 0xDEAD_BEEF,
                sent_us: 1234,
            })
            .await
            .expect("send Ping");

        // 4. Receive CodecConfig (`hvcC`) from live Mac mini CGVirtualDisplay + ScreenCaptureKit + M1 VideoToolbox.
        let mut decoder: Option<ClientVideoDecoder> = None;
        let mut got_pong = false;
        let deadline = Instant::now() + Duration::from_secs(20);
        while decoder.is_none() || !got_pong {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for live CodecConfig/Pong from remote Mac mini (got_pong={got_pong}, has_decoder={})",
                decoder.is_some()
            );
            let msg = match client.transport_mut().recv_control().await {
                Ok(msg) => msg,
                Err(err) => {
                    let close_info = client.transport_mut().raw_session().closed().await;
                    panic!(
                        "recv control from live Home Room.app failed: {err:?}; session closed: {close_info:?}"
                    );
                }
            };
            match msg {
                ControlMessage::Pong { nonce, sent_us } => {
                    assert_eq!(nonce, 0xDEAD_BEEF);
                    assert_eq!(sent_us, 1234);
                    got_pong = true;
                    eprintln!("[E2E] Control Ping/Pong verified in {:?}", t0.elapsed());
                }
                ControlMessage::CodecConfig {
                    codec_epoch,
                    hvcc,
                    display: cfg_display,
                    ..
                } => {
                    assert!(!hvcc.is_empty(), "hvcC must not be empty");
                    assert_eq!(cfg_display, display);
                    eprintln!(
                        "[E2E] Received live CodecConfig epoch={codec_epoch} hvcc={}B profile={} bitDepthLuma={}",
                        hvcc.len(),
                        hvcc[1] & 0x1f,
                        8 + (hvcc[17] & 0x07),
                    );
                    client.set_codec_epoch(codec_epoch);
                    decoder = Some(
                        ClientVideoDecoder::open(codec_epoch, cfg_display, &hvcc)
                            .expect("open M2 Max ClientVideoDecoder from live remote hvcC"),
                    );
                }
                other => eprintln!("[E2E] Other control message: {other:?}"),
            }
        }
        let mut decoder = decoder.expect("decoder initialized");

        // 5. Send real InputDatagram (pointer move + button) to exercise MacInputInjector & trigger fresh screen activity.
        client
            .send_input(
                (15.0, -8.0),
                Some((640.0, 400.0)),
                Some(InputEvent::PointerButton {
                    button: PointerButton::Primary,
                    pressed: false,
                }),
            )
            .await
            .expect("send InputDatagram over Tailscale QUIC");

        // 6. Receive live FEC video datagrams, decode real 10-bit PQ HDR frames on M2 Max VideoToolbox, and send GCC feedback.
        let mut tracker = FeedbackTracker::new(Duration::from_millis(50));
        let mut decoded_frames = 0usize;
        let mut video_datagrams = 0usize;
        let mut cursor_datagrams = 0usize;
        let mut feedback_sent = 0usize;
        let video_deadline = Instant::now() + Duration::from_secs(15);

        while decoded_frames < 3 {
            assert!(
                Instant::now() < video_deadline,
                "timed out waiting for 3 decoded HDR frames (decoded={decoded_frames}, video_dgrams={video_datagrams}, cursor_dgrams={cursor_datagrams})"
            );
            let raw = client.transport_mut().raw_session().clone();
            let recv_fut = raw.recv_datagram().fuse();
            futures_util::pin_mut!(recv_fut);
            let dgram = recv_fut.await.expect("recv live Tailscale QUIC datagram");

            match client.ingest_datagram(&dgram).expect("ingest datagram") {
                ClientDatagramEvent::Video(events) => {
                    video_datagrams += 1;
                    let rx_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
                    for ev in events {
                        if let Some(fb) = tracker.on_reassembly(&ev, rx_us) {
                            client
                                .send_feedback(&fb)
                                .await
                                .expect("send GCC FeedbackDatagram");
                            feedback_sent += 1;
                        }
                        if let ReassemblyEvent::Frame(frame) = ev {
                            let pts = Duration::from_micros(u64::from(frame.pts_us));
                            let frames = decoder
                                .decode_access_unit(frame.codec_epoch, &frame.payload, pts)
                                .expect("M2 Max hardware decode live remote frame");
                            for decoded in frames {
                                assert_eq!(decoded.width(), display.pixel_width);
                                assert_eq!(decoded.height(), display.pixel_height);
                                assert!(
                                    decoded.io_surface().is_some(),
                                    "decoded frame must carry zero-copy IOSurface"
                                );
                                assert!(
                                    decoded.cv_pixel_buffer().is_some(),
                                    "decoded frame must carry CVPixelBuffer"
                                );
                                decoded_frames += 1;
                                eprintln!(
                                    "[E2E] Decoded live HDR frame #{decoded_frames}: {}x{} ({}B AU, IOSurface=ok) at {:?}",
                                    decoded.width(),
                                    decoded.height(),
                                    frame.payload.len(),
                                    t0.elapsed()
                                );
                            }
                        }
                    }
                }
                ClientDatagramEvent::Cursor(state) => {
                    cursor_datagrams += 1;
                    if cursor_datagrams == 1 {
                        eprintln!(
                            "[E2E] Received live CursorState seq={} id={:#x} pos=({:.1},{:.1}) visible={}",
                            state.seq, state.cursor_id, state.x_px, state.y_px, state.visible
                        );
                    }
                }
                ClientDatagramEvent::Ignored => {}
            }
        }

        eprintln!(
            "[E2E] SUCCESS: decoded={decoded_frames} live HDR frames, video_dgrams={video_datagrams}, cursor_dgrams={cursor_datagrams}, gcc_feedback={feedback_sent}, total={:?}",
            t0.elapsed()
        );
        client.transport_mut().close(0, "live tailscale e2e passed");
    });
}
