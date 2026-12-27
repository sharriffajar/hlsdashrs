//! Real-corpus parity test against local `ffmpeg` / `ffprobe` 6.1.1.
//! Generates real HLS (`-f hls`) and DASH (`-f dash`) outputs in a temporary
//! directory under `/tmp`, parses & validates them with `hlsdashrs`, checks
//! parity against `ffprobe`, verifies canonical round-tripping, runs a quick
//! throughput benchmark, and cleans up `/tmp` on exit.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use hlsdashrs::{
    expand_segment_url, expand_timeline, inspect_manifest, parse_dash_str, parse_hls_str,
    HlsLimits, HlsPlaylist, Manifest, SegmentUrlVars, Severity, XmlLimits,
    DEFAULT_MAX_TIMELINE_SEGMENTS,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = PathBuf::from(format!("/tmp/{prefix}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_ok(cmd: &mut Command, label: &str) {
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {label}: {e}"));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{label} failed ({}):\n{stderr}", output.status);
    }
}

fn ffprobe_value(file: &Path, entries: &str, select: Option<&str>) -> String {
    let mut cmd = Command::new("ffprobe");
    cmd.args(["-v", "error"]);
    if let Some(sel) = select {
        cmd.args(["-select_streams", sel]);
    }
    cmd.args([
        "-show_entries",
        entries,
        "-of",
        "default=noprint_wrappers=1:nokey=1",
    ]);
    cmd.arg(file);
    let out = cmd.output().expect("run ffprobe");
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        panic!("ffprobe failed on {}: {err}", file.display());
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn bench_parse(label: &str, input: &str, iters: usize) {
    let bytes = input.len();
    let start = Instant::now();
    for _ in 0..iters {
        let _ = std::hint::black_box(inspect_manifest(std::hint::black_box(input)).unwrap());
    }
    let elapsed = start.elapsed().as_secs_f64();
    let manifests_per_sec = iters as f64 / elapsed;
    let mb_per_sec = (bytes as f64 * iters as f64) / (1024.0 * 1024.0) / elapsed;
    println!(
        "  bench {label:<18}: {manifests_per_sec:>10.0} manifests/s | {mb_per_sec:>7.2} MiB/s ({bytes} B x {iters})"
    );
}

fn main() {
    let tmp = TempDir::new("hlsdashrs_diff");
    let src_mp4 = tmp.path().join("source.mp4");
    let hls_dir = tmp.path().join("hls");
    let hls_fmp4_dir = tmp.path().join("hls_fmp4");
    let dash_dir = tmp.path().join("dash");
    fs::create_dir_all(&hls_dir).unwrap();
    fs::create_dir_all(&hls_fmp4_dir).unwrap();
    fs::create_dir_all(&dash_dir).unwrap();

    println!("[1/5] Generating 6s synthetic H.264/AAC source with ffmpeg...");
    run_ok(
        Command::new("ffmpeg").args([
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=6:size=320x240:rate=25",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=6",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-g",
            "50",
            "-keyint_min",
            "50",
            "-sc_threshold",
            "0",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "64k",
            "-shortest",
            src_mp4.to_str().unwrap(),
        ]),
        "ffmpeg source",
    );

    let probed_dur: f64 = ffprobe_value(&src_mp4, "format=duration", None)
        .parse()
        .expect("parse probed duration");
    let probed_w: u32 = ffprobe_value(&src_mp4, "stream=width", Some("v:0"))
        .parse()
        .expect("parse probed width");
    let probed_h: u32 = ffprobe_value(&src_mp4, "stream=height", Some("v:0"))
        .parse()
        .expect("parse probed height");
    println!("  ffprobe source: {probed_dur:.3}s, {probed_w}x{probed_h}");

    println!("[2/5] Generating HLS (TS + master) with ffmpeg -f hls...");
    let hls_master = hls_dir.join("master.m3u8");
    let hls_media = hls_dir.join("prog.m3u8");
    run_ok(
        Command::new("ffmpeg").args([
            "-y",
            "-v",
            "error",
            "-i",
            src_mp4.to_str().unwrap(),
            "-c",
            "copy",
            "-f",
            "hls",
            "-hls_time",
            "2",
            "-hls_playlist_type",
            "vod",
            "-master_pl_name",
            "master.m3u8",
            "-hls_segment_filename",
            hls_dir.join("seg_%03d.ts").to_str().unwrap(),
            hls_media.to_str().unwrap(),
        ]),
        "ffmpeg hls ts",
    );

    let hls_master_txt = fs::read_to_string(&hls_master).expect("read hls master");
    let hls_media_txt = fs::read_to_string(&hls_media).expect("read hls media");

    let (m_master, s_master) = inspect_manifest(&hls_master_txt).expect("parse hls master");
    assert_eq!(s_master.variant_count, 1, "expected 1 HLS variant");
    assert!(
        s_master
            .resolutions
            .contains(&format!("{probed_w}x{probed_h}")),
        "HLS resolution mismatch"
    );
    assert!(
        s_master
            .issues
            .iter()
            .all(|i| i.severity != Severity::Error),
        "HLS master errors: {:?}",
        s_master.issues
    );
    assert!(
        s_master.codecs.iter().any(|c| c.contains("avc1")),
        "HLS codec missing avc1: {:?}",
        s_master.codecs
    );

    let (m_media, s_media) = inspect_manifest(&hls_media_txt).expect("parse hls media");
    assert!(
        s_media.segment_count >= 2,
        "expected >= 2 HLS segments, got {}",
        s_media.segment_count
    );
    assert!(
        (s_media.total_duration - probed_dur).abs() < 0.25,
        "HLS duration mismatch: {} vs {}",
        s_media.total_duration,
        probed_dur
    );
    assert!(!s_media.is_live, "HLS VOD should not be live");
    assert!(
        s_media.issues.iter().all(|i| i.severity != Severity::Error),
        "HLS media errors: {:?}",
        s_media.issues
    );

    // Round-trip check
    let rt_master =
        parse_hls_str(&m_master.emit(), HlsLimits::default()).expect("round-trip hls master");
    let rt_media =
        parse_hls_str(&m_media.emit(), HlsLimits::default()).expect("round-trip hls media");
    match (&m_master, &rt_master) {
        (Manifest::Hls(HlsPlaylist::Master(a)), HlsPlaylist::Master(b)) => {
            assert_eq!(a.variants.len(), b.variants.len());
            assert_eq!(a.variants[0].codecs, b.variants[0].codecs);
            assert_eq!(a.variants[0].resolution, b.variants[0].resolution);
        }
        _ => panic!("unexpected master round-trip shape"),
    }
    match (&m_media, &rt_media) {
        (Manifest::Hls(HlsPlaylist::Media(a)), HlsPlaylist::Media(b)) => {
            assert_eq!(a.segments.len(), b.segments.len());
            assert!((a.total_duration() - b.total_duration()).abs() < 1e-4);
            assert_eq!(a.end_list, b.end_list);
        }
        _ => panic!("unexpected media round-trip shape"),
    }
    println!(
        "  HLS TS parity PASS: variants={}, segments={}, dur={:.3}s, res={:?}, codecs={:?}",
        s_master.variant_count,
        s_media.segment_count,
        s_media.total_duration,
        s_master.resolutions,
        s_master.codecs
    );

    println!("[3/5] Generating HLS fMP4 (EXT-X-MAP) with ffmpeg -f hls...");
    let hls_fmp4_pl = hls_fmp4_dir.join("prog.m3u8");
    run_ok(
        Command::new("ffmpeg").args([
            "-y",
            "-v",
            "error",
            "-i",
            src_mp4.to_str().unwrap(),
            "-c",
            "copy",
            "-f",
            "hls",
            "-hls_time",
            "2",
            "-hls_segment_type",
            "fmp4",
            "-hls_playlist_type",
            "vod",
            "-hls_fmp4_init_filename",
            "init.mp4",
            "-hls_segment_filename",
            hls_fmp4_dir.join("seg_%03d.m4s").to_str().unwrap(),
            hls_fmp4_pl.to_str().unwrap(),
        ]),
        "ffmpeg hls fmp4",
    );
    let hls_fmp4_txt = fs::read_to_string(&hls_fmp4_pl).expect("read hls fmp4");
    let (m_fmp4, s_fmp4) = inspect_manifest(&hls_fmp4_txt).expect("parse hls fmp4");
    let Manifest::Hls(HlsPlaylist::Media(fmp4_media)) = &m_fmp4 else {
        panic!("expected media playlist for fmp4");
    };
    assert!(
        fmp4_media.segments[0].map.is_some(),
        "expected EXT-X-MAP on fMP4 HLS"
    );
    assert!(s_fmp4.issues.iter().all(|i| i.severity != Severity::Error));
    println!(
        "  HLS fMP4 parity PASS: segments={}, map={:?}, dur={:.3}s",
        s_fmp4.segment_count,
        fmp4_media.segments[0].map.as_ref().map(|m| m.uri.as_str()),
        s_fmp4.total_duration
    );

    println!("[4/5] Generating DASH MPD with ffmpeg -f dash...");
    let mpd_path = dash_dir.join("manifest.mpd");
    run_ok(
        Command::new("ffmpeg").args([
            "-y",
            "-v",
            "error",
            "-i",
            src_mp4.to_str().unwrap(),
            "-c",
            "copy",
            "-f",
            "dash",
            "-seg_duration",
            "2",
            "-use_template",
            "1",
            "-use_timeline",
            "1",
            mpd_path.to_str().unwrap(),
        ]),
        "ffmpeg dash",
    );
    let mpd_txt = fs::read_to_string(&mpd_path).expect("read dash mpd");
    let (m_dash, s_dash) = inspect_manifest(&mpd_txt).expect("parse dash mpd");
    let Manifest::Dash(mpd) = &m_dash else {
        panic!("expected DASH MPD");
    };
    assert!(!s_dash.is_live, "DASH static MPD should not be live");
    assert_eq!(
        s_dash.variant_count, 2,
        "expected 2 DASH representations (video + audio)"
    );
    assert!(
        s_dash
            .resolutions
            .contains(&format!("{probed_w}x{probed_h}")),
        "DASH resolution mismatch"
    );
    assert!(
        s_dash.codecs.iter().any(|c| c.contains("avc1")),
        "DASH codec missing avc1: {:?}",
        s_dash.codecs
    );
    assert!(
        (s_dash.total_duration - probed_dur).abs() < 0.25,
        "DASH duration mismatch: {} vs {}",
        s_dash.total_duration,
        probed_dur
    );
    assert!(
        s_dash.issues.iter().all(|i| i.severity != Severity::Error),
        "DASH errors: {:?}",
        s_dash.issues
    );

    // Verify SegmentTimeline expansion and URL expansion against actual files on disk
    let mut expanded_checked = 0usize;
    for p in &mpd.periods {
        for aset in &p.adaptation_sets {
            for rep in &aset.representations {
                if let Some(st) = rep
                    .segment_template
                    .as_ref()
                    .or(aset.segment_template.as_ref())
                {
                    if let (Some(media_tmpl), Some(tl)) = (&st.media, &st.segment_timeline) {
                        let pairs = expand_timeline(tl, DEFAULT_MAX_TIMELINE_SEGMENTS)
                            .expect("expand timeline");
                        let start_num = st.start_number.unwrap_or(1);
                        for (idx, (t, _d)) in pairs.iter().enumerate() {
                            let url = expand_segment_url(
                                media_tmpl,
                                SegmentUrlVars {
                                    representation_id: &rep.id,
                                    number: start_num + idx as u64,
                                    time: *t,
                                    bandwidth: rep.bandwidth,
                                    sub_number: 0,
                                },
                            )
                            .expect("expand url");
                            let seg_file = dash_dir.join(&url);
                            assert!(
                                seg_file.exists(),
                                "expanded segment file missing: {}",
                                seg_file.display()
                            );
                            expanded_checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(
        expanded_checked >= 2,
        "expected expanded DASH segment files on disk"
    );

    // Round-trip MPD
    let rt_mpd = parse_dash_str(&m_dash.emit(), XmlLimits::default()).expect("round-trip dash mpd");
    assert_eq!(rt_mpd.mpd_type, mpd.mpd_type);
    assert_eq!(rt_mpd.total_segment_count(), mpd.total_segment_count());
    println!(
        "  DASH MPD parity PASS: reps={}, segments={}, expanded_on_disk={}, dur={:.3}s, res={:?}, codecs={:?}",
        s_dash.variant_count, s_dash.segment_count, expanded_checked, s_dash.total_duration, s_dash.resolutions, s_dash.codecs
    );

    println!("[5/5] Throughput benchmarks (release mode recommended):");
    bench_parse("hls_master", &hls_master_txt, 20_000);
    bench_parse("hls_media_ts", &hls_media_txt, 20_000);
    bench_parse("hls_media_fmp4", &hls_fmp4_txt, 20_000);
    bench_parse("dash_mpd", &mpd_txt, 10_000);

    // Synthesize a 1,000-segment media playlist for large-manifest throughput
    let mut big_hls = String::from("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n");
    for i in 0..1_000 {
        big_hls.push_str(&format!("#EXTINF:4.000000,\nseg_{i:05}.ts\n"));
    }
    big_hls.push_str("#EXT-X-ENDLIST\n");
    bench_parse("hls_1000_segs", &big_hls, 200);

    println!("All FFmpeg 6.1.1 parity checks passed. Temp dir will be cleaned up.");
}
