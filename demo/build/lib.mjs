// Shared helpers for recording a demo: scene timing from the narration, title cards, captions, and the final video.
// Same file in every demo repo. Needs ffmpeg and ffprobe on the machine; nothing here is a dependency of the app.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import path from "node:path";

export const wait = (ms) => new Promise((r) => setTimeout(r, ms));

export function setup(demoDir) {
  const spec = JSON.parse(readFileSync(path.join(demoDir, "build", "steps.json"), "utf8"));
  const STEP = Object.fromEntries(spec.steps.map((s) => [s.id, s]));
  const AUDIO = path.join(demoDir, "build", "audio");
  // If build/audio/<id>.wav exists (made by narrate.py) its length sets the scene length; otherwise it is estimated from the word count.
  const audioMs = (id) => {
    const f = path.join(AUDIO, `${id}.wav`);
    if (existsSync(f)) return Math.round(parseFloat(execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f]).toString()) * 1000);
    return Math.round((STEP[id].narration.split(/\s+/).length / 2.5) * 1000);
  };
  const starts = {}, ends = {};
  let t0 = Date.now();
  const timing = {
    start() { t0 = Date.now(); },
    begin(id) { starts[id] = Date.now() - t0; },
    // Hold the scene until the narration has finished plus a short pause, and at least minMs after it began.
    async end(id, minMs = 0) {
      const want = Math.max(minMs, audioMs(id) + 900);
      const left = want - (Date.now() - t0 - starts[id]);
      if (left > 0) await wait(left);
      ends[id] = Date.now() - t0;
    },
    now: () => Date.now() - t0,
  };
  return { spec, STEP, AUDIO, audioMs, starts, ends, timing };
}

export async function cardPage(page, step, label) {
  const esc = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  await page.setContent(`<!doctype html><meta charset=utf-8><body style="margin:0;background:#14213d;color:#fff;font:28px/1.45 system-ui,sans-serif;
    display:flex;align-items:center;justify-content:center;height:100vh"><div style="max-width:1040px;padding:0 40px">
    <div style="color:#f4b942;font:700 18px system-ui;letter-spacing:.12em;text-transform:uppercase;margin-bottom:14px">${esc(label)}</div>
    <h1 style="font-size:44px;line-height:1.2;margin:0 0 28px">${esc(step.title)}</h1>
    <ul style="padding-left:1.1em;margin:0">${step.bullets.map((b) => `<li style="margin:0 0 14px;font-size:${step.bullets.length > 4 ? 24 : 28}px">${esc(b)}</li>`).join("")}</ul>
    </div></body>`);
}

const vttTime = (ms) => { const h = Math.floor(ms / 3600000), m = Math.floor(ms / 60000) % 60, s = Math.floor(ms / 1000) % 60, r = Math.floor(ms % 1000);
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(r).padStart(3, "0")}`; };

// Captions (WebVTT) from the narration, timed across each scene; the video with the voice and a caption track; a copy with captions burned in.
export function finish({ TMP, DEMO, spec, AUDIO, audioMs, starts, ends, total }) {
  const cues = [];
  for (const st of spec.steps) {
    const sentences = st.narration.match(/[^.!?]+[.!?]+(\s|$)/g)?.map((x) => x.trim()) ?? [st.narration];
    const words = sentences.map((x) => x.split(/\s+/).length), sum = words.reduce((a, b) => a + b, 0);
    const speech = Math.min(audioMs(st.id), ends[st.id] - starts[st.id] - 300);
    let at = starts[st.id] + 150;
    sentences.forEach((x, k) => {
      const len = (speech * words[k]) / sum;
      const parts = x.length > 42 ? (() => { const mid = x.lastIndexOf(" ", Math.ceil(x.length / 2) + 6); return [x.slice(0, mid), x.slice(mid + 1)]; })() : [x];
      cues.push(`${vttTime(at)} --> ${vttTime(at + len)}\n${parts.join("\n")}`);
      at += len;
    });
  }
  const vtt = path.join(DEMO, "walkthrough.vtt");
  writeFileSync(vtt, "WEBVTT\n\n" + cues.map((c, i) => `${i + 1}\n${c}`).join("\n\n") + "\n");
  writeFileSync(path.join(DEMO, "build", "timeline.json"), JSON.stringify({ starts, ends, total }, null, 1));

  const webm = readdirSync(TMP).find((f) => f.endsWith(".webm"));
  const have = spec.steps.filter((x) => existsSync(path.join(AUDIO, `${x.id}.wav`)));
  const out = path.join(DEMO, "walkthrough.mp4");
  const args = ["-y", "-loglevel", "error", "-i", path.join(TMP, webm)];
  have.forEach((x) => args.push("-i", path.join(AUDIO, `${x.id}.wav`)));
  args.push("-i", vtt);
  const subIdx = 1 + have.length;
  if (have.length) {
    const parts = have.map((x, k) => `[${k + 1}:a]adelay=${starts[x.id]}|${starts[x.id]}[a${k}]`);
    const filter = parts.join(";") + ";" + have.map((_, k) => `[a${k}]`).join("") + `amix=inputs=${have.length}:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=11[aud]`;
    args.push("-filter_complex", filter, "-map", "0:v", "-map", "[aud]", "-map", String(subIdx), "-c:a", "aac", "-b:a", "96k");
  } else args.push("-map", "0:v", "-map", String(subIdx), "-an");
  args.push("-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "27", "-preset", "slow", "-c:s", "mov_text",
    "-metadata:s:s:0", "language=eng", "-metadata:s:s:0", "title=English captions", "-t", ((total) / 1000).toFixed(3), "-movflags", "+faststart", out);
  execFileSync("ffmpeg", args);

  const style = "FontName=DejaVu Sans,FontSize=12,Bold=1,PrimaryColour=&H00FFFFFF,OutlineColour=&H00201008,BorderStyle=1,Outline=1.8,Shadow=0,MarginV=18";
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", out, "-vf", `subtitles=${vtt}:force_style='${style}'`,
    "-map", "0:v", ...(have.length ? ["-map", "0:a", "-c:a", "copy"] : ["-an"]), "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "27", "-preset", "slow", "-movflags", "+faststart",
    path.join(DEMO, "walkthrough-open-captions.mp4")]);
  // The replay page reads its steps from steps.js (one source: build/steps.json).
  writeFileSync(path.join(DEMO, "steps.js"), "// Generated from build/steps.json by build/record.mjs. Do not edit by hand.\nwindow.DEMO = " + JSON.stringify(spec, null, 1) + ";\n");
  return have.length;
}
