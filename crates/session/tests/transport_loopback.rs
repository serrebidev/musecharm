//! Full-stack loopback: Noise XX handshake, then an encrypted
//! `POST /api/gadget/control` request from the device side and an encrypted
//! response from a test VM side, mirroring the SDK's test_link_transport.
//! No network, no token: both ends are this crate plus the reference
//! responder.

use musecharm_session::envelope::{
    encode_service_frame, ApplicationResponse, ServiceFrame, ServiceType,
};
use musecharm_session::framing::{encode_noise_frames, NoiseFrameDecoder};
use musecharm_session::noise_xx::{CipherState, NoiseXXInitiator, NoiseXXResponder};
use musecharm_session::transport::{
    decode_request_envelope, encode_response_envelope, DecryptedFrame, NoiseTransport,
};

/// The VM side of one stream: decrypts request envelopes, encrypts responses.
struct FakeVm {
    send: CipherState,
    recv: CipherState,
    decoder: NoiseFrameDecoder,
    chunk_id: i64,
}

impl FakeVm {
    fn decrypt_request(&mut self, ciphertext: &[u8]) -> ServiceFrame {
        let plain = self.recv.decrypt_with_ad(b"", ciphertext).unwrap();
        let assembled = self.decoder.decode(&plain).unwrap().expect("complete message");
        decode_request_envelope(&assembled).unwrap()
    }

    fn encrypt_response(&mut self, frame: &ServiceFrame) -> Vec<Vec<u8>> {
        let envelope = encode_response_envelope(frame);
        self.chunk_id += 1;
        encode_noise_frames(&envelope, self.chunk_id)
            .unwrap()
            .iter()
            .map(|f| self.send.encrypt_with_ad(b"", f).unwrap())
            .collect()
    }
}

#[test]
fn handshake_then_encrypted_control_roundtrip() {
    let mut initiator = NoiseXXInitiator::new();
    let mut responder = NoiseXXResponder::new(Vec::new());
    initiator.initialize().unwrap();
    responder.initialize().unwrap();
    let msg1 = initiator.write_message1().unwrap();
    let msg2 = responder.read_message1_and_write_message2(&msg1).unwrap();
    initiator.read_message2(&msg2).unwrap();
    let msg3 = initiator.write_message3().unwrap();
    responder.read_message3(&msg3).unwrap();

    let (i_send, i_recv) = initiator.split().unwrap();
    let (r_send, r_recv) = responder.split().unwrap();
    let mut device = NoiseTransport::new(i_send, i_recv);
    let mut vm = FakeVm { send: r_send, recv: r_recv, decoder: NoiseFrameDecoder::new(), chunk_id: 100 };

    // Device opens the control stream on the Gadget service.
    let opened = device
        .start_stream_request("POST", "/api/gadget/control", ServiceType::Gadget, &[])
        .unwrap();
    assert_eq!(opened.stream_id, 1);
    let mut request_frame = None;
    for ciphertext in &opened.frames {
        request_frame = Some(vm.decrypt_request(ciphertext));
    }
    let request_frame = request_frame.unwrap();
    assert_eq!(request_frame.stream_id, 1);
    match &request_frame.value {
        Some(musecharm_session::envelope::ServiceFrameValue::Request(req)) => {
            assert_eq!(req.verb, "POST");
            assert_eq!(req.path, "/api/gadget/control");
            assert!(!req.end_body);
        }
        other => panic!("expected request frame, got {other:?}"),
    }

    // VM replies 200 with a body; device decrypts it on the same stream.
    let response = ServiceFrame::response(
        1,
        ApplicationResponse { status: 200, headers: vec![], body: b"{\"ok\":true}".to_vec(), end_body: true },
    );
    let mut got = None;
    for ciphertext in vm.encrypt_response(&response) {
        if let Some(frame) = device.decrypt_frame(&ciphertext).unwrap() {
            got = Some(frame);
        }
    }
    let (stream_id, frame) = got.expect("complete response");
    assert_eq!(stream_id, 1);
    match frame {
        DecryptedFrame::Response(r) => {
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"{\"ok\":true}");
            assert!(r.end_body);
        }
        other => panic!("expected response, got {other:?}"),
    }

    // A request frame from the VM side must be rejected by the device.
    let bogus = ServiceFrame::request(9, Default::default());
    let frames = vm.encrypt_response(&bogus);
    assert!(device.decrypt_frame(&frames[0]).is_err());
}

// Keep encode_service_frame referenced for envelope symmetry checks.
#[test]
fn envelope_roundtrip_bytes() {
    let frame = ServiceFrame::response(
        7,
        ApplicationResponse { status: 404, headers: vec![], body: b"no".to_vec(), end_body: true },
    );
    let bytes = encode_service_frame(&frame);
    let back = musecharm_session::envelope::decode_service_frame(&bytes).unwrap();
    assert_eq!(back, frame);
}
