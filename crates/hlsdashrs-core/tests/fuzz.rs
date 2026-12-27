//! Deterministic hardening & fuzz suite (40,000+ iterations, 0 panics, 0 hangs).

use hlsdashrs_core::{
    expand_segment_url, expand_timeline, parse_attribute_list, parse_dash_bytes, parse_hls_bytes,
    parse_iso8601_duration, parse_manifest_bytes, parse_xml, HlsLimits, Limits, SegmentTimeline,
    SegmentTimelineEntry, SegmentUrlVars, XmlLimits,
};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"#EXTM3U:,-=\"'<>/?!&$%0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n \t@";
    let mut buf = seed.to_vec();
    let ops = 1 + rng.next_usize(6);
    for _ in 0..ops {
        let op = rng.next_usize(5);
        match op {
            0 if !buf.is_empty() => {
                let idx = rng.next_usize(buf.len());
                buf[idx] = ALPHABET[rng.next_usize(ALPHABET.len())];
            }
            1 if !buf.is_empty() => {
                let idx = rng.next_usize(buf.len());
                buf[idx] = (rng.next_u64() & 0xff) as u8;
            }
            2 if buf.len() < 512 => {
                let idx = rng.next_usize(buf.len() + 1);
                buf.insert(idx, ALPHABET[rng.next_usize(ALPHABET.len())]);
            }
            3 if !buf.is_empty() => {
                let idx = rng.next_usize(buf.len());
                buf.remove(idx);
            }
            _ => {
                let new_len = rng.next_usize(buf.len() + 1);
                buf.truncate(new_len);
            }
        }
    }
    buf
}

#[test]
fn fuzz_40000_malformed_inputs_no_panics() {
    let hls_seeds: &[&[u8]] = &[
        b"#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:6\n#EXTINF:5.5,title\nseg0.ts\n#EXT-X-ENDLIST\n",
        b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360,CODECS=\"avc1.42e00a,mp4a.40.2\"\nlow.m3u8\n",
        b"#EXTM3U\r\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"En, 5.1\",URI=\"a.m3u8\"\r\n",
        b"#EXTM3U\n#EXT-X-PART-INF:PART-TARGET=0.5\n#EXT-X-PART:DURATION=0.5,URI=\"p0.m4s\",INDEPENDENT=YES\n#EXTINF:1.0,\ns0.m4s\n",
        b"\xef\xbb\xbf#EXTM3U\r\n#EXT-X-VERSION:4\r\n#EXT-X-TARGETDURATION:6\r\n#EXT-X-KEY:METHOD=AES-128,URI=\"k.bin\"\r\n#EXTINF:2.0,\r\n#EXT-X-BYTERANGE:100@0\r\nb.ts\r\n#EXT-X-DISCONTINUITY\r\n#EXTINF:2.0,\r\n#EXT-X-BYTERANGE:50\r\nb.ts\r\n",
    ];
    let dash_seeds: &[&[u8]] = &[
        br#"<?xml version="1.0"?><MPD type="static" mediaPresentationDuration="PT10S"><Period><AdaptationSet mimeType="video/mp4"><SegmentTemplate timescale="1000" duration="2000" media="c-$RepresentationID$-$Number%05d$.m4s"/><Representation id="0" bandwidth="500000" width="640" height="360"/></AdaptationSet></Period></MPD>"#,
        br#"<MPD type="dynamic"><Period><AdaptationSet><SegmentTemplate><SegmentTimeline><S t="0" d="4000" r="2"/></SegmentTimeline></SegmentTemplate><Representation id="1" bandwidth="1000"/></AdaptationSet></Period></MPD>"#,
        br#"<!DOCTYPE a [<!ENTITY x "y">]><MPD>&x;</MPD>"#,
        br#"<!-- c --><MPD a="&#x27;&#60;"><![CDATA[raw]]><Period><S d="1" r="-1"/></Period></MPD>"#,
    ];
    let iso_seeds: &[&str] = &[
        "PT1H2M3.5S",
        "P1DT2H3M4.567S",
        "P0DT0H0M10S",
        "PT0S",
        "-PT1S",
        "P99999999Y",
    ];
    let url_seeds: &[&str] = &[
        "chunk-$RepresentationID$-$Number%05d$.m4s",
        "init-$RepresentationID$-$Time%08d$-$$.mp4",
        "bad-$Foo$-$Number%999d$.m4s",
    ];

    let mut rng = Rng(0x5EED_CAFE_BABE_1234);
    let hls_limits = HlsLimits {
        max_input_bytes: 16 * 1024,
        max_lines: 512,
        max_line_bytes: 1024,
        max_attributes: 32,
        max_items: 256,
    };
    let xml_limits = XmlLimits {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_nodes: 512,
        max_attributes: 32,
        max_value_bytes: 2048,
        max_decoded_bytes: 16 * 1024,
    };
    let limits = Limits {
        hls: hls_limits,
        xml: xml_limits,
    };

    let iterations = 40_000usize;
    for i in 0..iterations {
        match i % 5 {
            0 => {
                let seed = hls_seeds[rng.next_usize(hls_seeds.len())];
                let data = mutate(&mut rng, seed);
                let _ = parse_hls_bytes(&data, hls_limits);
                let _ = parse_manifest_bytes(&data, limits);
                if let Ok(s) = std::str::from_utf8(&data) {
                    let _ = parse_attribute_list(s, 1, 32);
                }
            }
            1 => {
                let seed = dash_seeds[rng.next_usize(dash_seeds.len())];
                let data = mutate(&mut rng, seed);
                let _ = parse_dash_bytes(&data, xml_limits);
                let _ = parse_manifest_bytes(&data, limits);
                if let Ok(s) = std::str::from_utf8(&data) {
                    let _ = parse_xml(s, xml_limits);
                }
            }
            2 => {
                let seed = iso_seeds[rng.next_usize(iso_seeds.len())].as_bytes();
                let data = mutate(&mut rng, seed);
                if let Ok(s) = std::str::from_utf8(&data) {
                    let _ = parse_iso8601_duration(s);
                }
            }
            3 => {
                let seed = url_seeds[rng.next_usize(url_seeds.len())].as_bytes();
                let data = mutate(&mut rng, seed);
                if let Ok(s) = std::str::from_utf8(&data) {
                    let _ = expand_segment_url(
                        s,
                        SegmentUrlVars {
                            representation_id: "v0",
                            number: i as u64,
                            time: (i as u64).wrapping_mul(4000),
                            bandwidth: 1_234_567,
                            sub_number: 1,
                        },
                    );
                }
            }
            _ => {
                let tl = SegmentTimeline {
                    entries: vec![SegmentTimelineEntry {
                        t: Some(rng.next_u64()),
                        d: rng.next_u64(),
                        r: (rng.next_u64() as i64) % 10_000,
                    }],
                };
                let _ = expand_timeline(&tl, 64);
            }
        }
    }
}
