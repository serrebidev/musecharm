//! Native Windows audio via WASAPI (cpal): microphone capture,
//! speaker playback, and MP3 decoding of TTS replies (symphonia).
//!
//! Everything Muse hears or says is PCM16LE mono 24 kHz on the wire
//! (the realtime call format); voice notes are the same samples wrapped
//! in a WAV container. Capture runs at the device's own rate and is
//! downmixed and resampled here, so no device configuration is assumed.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use musecharm_session::voice::SAMPLE_RATE;

/// Resamples mono f32 samples between rates (linear interpolation).
pub fn resample(samples: &[f32], from_rate: u32, to_rate: u32) -> Vec<f32> {
    if samples.is_empty() || from_rate == to_rate {
        return samples.to_vec();
    }
    let out_len = (samples.len() as u64 * to_rate as u64 / from_rate as u64) as usize;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 * from_rate as f64 / to_rate as f64;
        let index = pos.floor() as usize;
        let frac = (pos - index as f64) as f32;
        let a = samples.get(index).copied().unwrap_or(0.0);
        let b = samples.get(index + 1).copied().unwrap_or(a);
        out.push(a + (b - a) * frac);
    }
    out
}

pub fn f32_to_i16(samples: &[f32]) -> Vec<i16> {
    samples
        .iter()
        .map(|s| (s.clamp(-1.0, 1.0) * i16::MAX as f32) as i16)
        .collect()
}

/// Wraps PCM16LE mono samples in a WAV container.
pub fn wav_encode(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // byte rate
    out.extend_from_slice(&2u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for sample in samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

/// Decodes an MP3 (a TTS reply) to PCM16LE mono at its own sample
/// rate. Returns (samples, sample_rate).
pub fn decode_mp3(bytes: &[u8]) -> Result<(Vec<i16>, u32), String> {
    use symphonia::core::audio::SampleBuffer;
    use symphonia::core::codecs::DecoderOptions;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::io::MediaSourceStream;
    use symphonia::core::meta::MetadataOptions;
    use symphonia::core::probe::Hint;

    let cursor = std::io::Cursor::new(bytes.to_vec());
    let source = MediaSourceStream::new(Box::new(cursor), Default::default());
    let mut hint = Hint::new();
    hint.with_extension("mp3");
    let probed = symphonia::default::get_probe()
        .format(&hint, source, &FormatOptions::default(), &MetadataOptions::default())
        .map_err(|e| format!("could not read the reply audio: {e}"))?;
    let mut format = probed.format;
    let track = format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != symphonia::core::codecs::CODEC_TYPE_NULL)
        .ok_or("the reply audio has no audio track")?;
    let track_id = track.id;
    let mut decoder = symphonia::default::get_codecs()
        .make(&track.codec_params, &DecoderOptions::default())
        .map_err(|e| format!("could not decode the reply audio: {e}"))?;
    let mut samples: Vec<i16> = Vec::new();
    let mut rate = SAMPLE_RATE;
    while let Ok(packet) = format.next_packet() {
        if packet.track_id() != track_id {
            continue;
        }
        let decoded = match decoder.decode(&packet) {
            Ok(decoded) => decoded,
            Err(_) => continue,
        };
        rate = decoded.spec().rate;
        let channels = decoded.spec().channels.count();
        let mut buffer = SampleBuffer::<f32>::new(decoded.capacity() as u64, *decoded.spec());
        buffer.copy_interleaved_ref(decoded);
        let interleaved = buffer.samples();
        if channels <= 1 {
            samples.extend(f32_to_i16(interleaved));
        } else {
            for frame in interleaved.chunks(channels) {
                let mono = frame.iter().sum::<f32>() / channels as f32;
                samples.push((mono.clamp(-1.0, 1.0) * i16::MAX as f32) as i16);
            }
        }
    }
    if samples.is_empty() {
        return Err("the reply audio was empty".to_string());
    }
    Ok((samples, rate))
}

// -- Capture -------------------------------------------------------------------

/// A running microphone capture. Samples accumulate (device rate,
/// mono f32) until taken.
pub struct Recorder {
    _stream: cpal::Stream,
    buffer: Arc<Mutex<Vec<f32>>>,
    rate: u32,
}

impl Recorder {
    pub fn start() -> Result<Recorder, String> {
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or("no microphone is available")?;
        let config = device
            .default_input_config()
            .map_err(|e| format!("microphone is not available: {e}"))?;
        let rate = config.sample_rate().0;
        let channels = config.channels() as usize;
        let buffer = Arc::new(Mutex::new(Vec::<f32>::new()));
        let sink = buffer.clone();
        let stream = device
            .build_input_stream(
                &config.into(),
                move |data: &[f32], _: &cpal::InputCallbackInfo| {
                    let mut mono = Vec::with_capacity(data.len() / channels.max(1));
                    if channels <= 1 {
                        mono.extend_from_slice(data);
                    } else {
                        for frame in data.chunks(channels) {
                            mono.push(frame.iter().sum::<f32>() / channels as f32);
                        }
                    }
                    sink.lock().unwrap().extend(mono);
                },
                |_| {},
                None,
            )
            .map_err(|e| format!("could not open the microphone: {e}"))?;
        stream.play().map_err(|e| format!("could not start the microphone: {e}"))?;
        Ok(Recorder { _stream: stream, buffer, rate })
    }

    /// Takes the captured samples so far, as PCM16LE mono 24 kHz.
    pub fn take_24k(&self) -> Vec<i16> {
        let raw: Vec<f32> = std::mem::take(&mut *self.buffer.lock().unwrap());
        f32_to_i16(&resample(&raw, self.rate, SAMPLE_RATE))
    }

    /// Stops capture and returns everything recorded, 24 kHz mono.
    pub fn finish(self) -> Vec<i16> {
        self.take_24k()
    }
}

// -- Playback --------------------------------------------------------------------

/// Shared playback queue for PCM16LE mono at a fixed rate: the call
/// engine and the TTS player push samples; one output stream drains.
#[derive(Default)]
pub struct PlayQueue {
    pub samples: VecDeque<i16>,
    /// Audible (non-silent) samples not yet played: the half-duplex
    /// gate reads this through `CallAudio`.
    pub audible_pending: usize,
}

pub struct Player {
    _stream: cpal::Stream,
    pub queue: Arc<Mutex<PlayQueue>>,
}

impl Player {
    /// Opens the default output device at `rate` (mono). The stream
    /// plays silence when the queue is empty.
    pub fn start(rate: u32) -> Result<Player, String> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or("no speaker is available")?;
        let supported = device
            .default_output_config()
            .map_err(|e| format!("speaker is not available: {e}"))?;
        let device_rate = supported.sample_rate().0;
        let channels = supported.channels() as usize;
        let config: cpal::StreamConfig = supported.into();
        let queue = Arc::new(Mutex::new(PlayQueue::default()));
        let sink = queue.clone();
        let ratio = rate as f64 / device_rate as f64;
        let mut position = 0.0f64;
        let mut last_sample = 0.0f32;
        let stream = device
            .build_output_stream(
                &config,
                move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                    let mut queue = sink.lock().unwrap();
                    for frame in data.chunks_mut(channels.max(1)) {
                        position += ratio;
                        while position >= 1.0 {
                            position -= 1.0;
                            match queue.samples.pop_front() {
                                Some(next) => {
                                    if next != 0 && queue.audible_pending > 0 {
                                        queue.audible_pending -= 1;
                                    }
                                    last_sample = next as f32 / i16::MAX as f32;
                                }
                                None => last_sample = 0.0,
                            }
                        }
                        for channel in frame.iter_mut() {
                            *channel = last_sample;
                        }
                    }
                },
                |_| {},
                None,
            )
            .map_err(|e| format!("could not open the speaker: {e}"))?;
        stream.play().map_err(|e| format!("could not start the speaker: {e}"))?;
        Ok(Player { _stream: stream, queue })
    }

    pub fn push(&self, samples: &[i16]) {
        let mut queue = self.queue.lock().unwrap();
        queue.samples.extend(samples.iter().copied());
        queue.audible_pending += samples.iter().filter(|s| **s != 0).count();
    }

    /// Discards everything queued (barge-in / stop-speaking). Returns
    /// how many samples were dropped.
    pub fn flush(&self) -> usize {
        let mut queue = self.queue.lock().unwrap();
        let dropped = queue.samples.len();
        queue.samples.clear();
        queue.audible_pending = 0;
        dropped
    }

    pub fn is_playing(&self) -> bool {
        let queue = self.queue.lock().unwrap();
        !queue.samples.is_empty()
    }

    pub fn audible_pending(&self) -> usize {
        self.queue.lock().unwrap().audible_pending
    }
}

/// Plays MP3 bytes (a TTS reply) on a dedicated thread; returns a stop
/// flag and a done flag. Stop-speaking sets the stop flag: playback
/// halts and the thread exits.
pub fn play_mp3(bytes: Vec<u8>) -> Result<(Arc<AtomicBool>, Arc<AtomicBool>), String> {
    let (samples, rate) = decode_mp3(&bytes)?;
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let thread_stop = stop.clone();
    let thread_done = done.clone();
    std::thread::Builder::new()
        .name("musecharm-tts".to_string())
        .spawn(move || {
            if let Ok(player) = Player::start(rate) {
                player.push(&samples);
                while !thread_stop.load(Ordering::Relaxed) && player.is_playing() {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            thread_done.store(true, Ordering::Relaxed);
        })
        .map_err(|e| e.to_string())?;
    Ok((stop, done))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_header_and_len() {
        let wav = wav_encode(&[0, 1000, -1000], 24000);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(wav.len(), 44 + 6);
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 24000);
    }

    #[test]
    fn resample_doubles_and_halves() {
        let input = vec![0.0f32, 1.0, 0.0, -1.0];
        let doubled = resample(&input, 24000, 48000);
        assert_eq!(doubled.len(), 8);
        let halved = resample(&input, 48000, 24000);
        assert_eq!(halved.len(), 2);
        assert_eq!(resample(&input, 24000, 24000), input);
    }
}
