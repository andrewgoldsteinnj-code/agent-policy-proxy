"""Make the narration audio, one WAV per step, from the text in steps.json.

Voice: Kokoro-82M (Apache-2.0), run on the CPU. It needs a Python environment that has torch, transformers, loguru,
scipy, numpy, safetensors and huggingface_hub. None of that is a dependency of the app or the demo page.

Safety choices (run it with `python -I`):
- Weights come only as safetensors, never as pickle. The model file and the voice file are checked against the SHA-256
  values below before they are read; a mismatch stops the run.
- The model code is read from the Kokoro package's own three files (model.py, modules.py, istftnet.py), reviewed first.
  The package's other code (its text-to-phoneme step and its downloader) is not used, so nothing is fetched at run time.
- Text is turned into phonemes here, from the word list that ships with the misaki package (us_gold.json and
  us_silver.json). A word that is not in the list stops the run, and the fix is to respell it in RESPELL below.

Settings (environment variables):
  KOKORO_SRC     directory holding the three Kokoro .py files
  KOKORO_MODEL   kokoro-v1_0.safetensors
  KOKORO_VOICE   a voices__*.safetensors file
  KOKORO_CONFIG  config.json from hexgrad/Kokoro-82M
  MISAKI_DATA    directory holding us_gold.json and us_silver.json
Output: demo/build/audio/<step id>.wav (24 kHz, mono)
"""
import hashlib
import importlib
import json
import os
import re
import sys
import types
import wave
from pathlib import Path

# SHA-256 values from the Kokoro vetting report (gamejam-vetted, hexgrad_Kokoro-82M/REPORT.md).
EXPECTED = {
    "kokoro-v1_0.safetensors": "ee651e5529c04d5e83877072567b4d655f5a061e2be656107ebc78bca40fa68a",
    "voices__af_heart.safetensors": "feb613d2f760d35bf7297ff8518f0e714938ffc7b700db19fe53110a050289a6",
    "voices__am_michael.safetensors": "28bb739173f66848cf224bd4361e7c3d9c1a25c598f73a0f4451eff72331a957",
}
# Words the word list lacks, respelled with words it has.
# A value that starts with "=" is raw phonemes (Kokoro's own alphabet: A is the vowel in "day", I the vowel in "my").
RESPELL = {"priya": "=pɹˈiə", "ai": "=ˌA ˈI", "kokoro": "koh koh roh", "aws": "=ˌA dˈʌbəlyˌu ˈɛs",
           "dns": "=dˌi ˌɛn ˈɛs", "grpc": "=ʤˌi ɑɹpˌi sˈi", "localhost": "=lˈOkᵊlhˌOst", "verified": "=vˈɛɹɪfˌId", "forged": "=fˈɔɹʤd"}
VOICELESS = set("pktfsθʃʧh")

HERE = Path(__file__).resolve().parent
STEPS = json.loads((HERE / "steps.json").read_text(encoding="utf-8"))["steps"]
OUT = HERE / "audio"


def env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"Set {name}. See the top of this file.")
    return Path(value)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check(path):
    want = EXPECTED.get(path.name)
    if want is None:
        sys.exit(f"{path.name} is not in the vetted list in this script.")
    if sha256(path) != want:
        sys.exit(f"{path.name}: SHA-256 does not match the vetting report. Not loading it.")


def load_lexicon(data_dir):
    lex = {}
    for name in ("us_silver.json", "us_gold.json"):  # gold last, so it wins
        for word, ph in json.loads((data_dir / name).read_text(encoding="utf-8")).items():
            lex[word.lower()] = ph if isinstance(ph, str) else ph.get("DEFAULT") or next(iter(ph.values()))
    return lex


def word_phonemes(word, lex, missing):
    word = word.lower()
    if word in RESPELL and RESPELL[word].startswith("="):
        return RESPELL[word][1:]
    if word in RESPELL:
        return " ".join(word_phonemes(w, lex, missing) for w in RESPELL[word].split())
    if word in lex:
        return lex[word]
    for suffix in ("'s", "s"):
        if word.endswith(suffix) and word[: -len(suffix)] in lex:
            base = lex[word[: -len(suffix)]]
            return base + ("s" if base[-1] in VOICELESS else "z")
    if word.endswith("ies") and word[:-3] + "y" in lex:
        return lex[word[:-3] + "y"] + "z"
    missing.add(word)
    return ""


def phonemize(text, lex, missing):
    out = []
    for tok in re.findall(r"[A-Za-z']+|[.,:;!?]", text):
        if tok[0].isalpha() or tok[0] == "'":
            out.append(word_phonemes(tok, lex, missing))
        elif out:
            out[-1] += tok
    return " ".join(p for p in out if p)


def main():
    src, model_file, voice_file, config_file, data_dir = (
        env("KOKORO_SRC"), env("KOKORO_MODEL"), env("KOKORO_VOICE"), env("KOKORO_CONFIG"), env("MISAKI_DATA"))
    check(model_file)
    check(voice_file)
    lex = load_lexicon(data_dir)

    missing = set()
    todo = []
    for st in STEPS:
        sentences = re.findall(r"[^.!?]+[.!?]+", st["narration"]) or [st["narration"]]
        todo.append((st["id"], [phonemize(s.strip(), lex, missing) for s in sentences]))
    if missing:
        sys.exit("Words not in the word list (add them to RESPELL): " + ", ".join(sorted(missing)))

    from loguru import logger
    logger.remove()  # the model code logs every phoneme at debug level
    import numpy as np
    import torch
    from safetensors.torch import load_file

    # The package folder is made on the fly so only the three reviewed files are imported.
    pkg = types.ModuleType("kmini")
    pkg.__path__ = [str(src)]
    sys.modules["kmini"] = pkg
    kmodel = importlib.import_module("kmini.model")

    flat = load_file(str(model_file))
    grouped = {}
    for key, tensor in flat.items():
        part, rest = key.split(".", 1)
        grouped.setdefault(part, {})[rest] = tensor
    real_load = torch.load
    torch.load = lambda *a, **k: grouped  # the model class asks for a pickle; hand it the safetensors data instead
    try:
        model = kmodel.KModel(config=str(config_file), model="unused").eval()
    finally:
        torch.load = real_load
    voice = load_file(str(voice_file))["tensor"]  # (510, 1, 256)

    OUT.mkdir(exist_ok=True)
    rate = 24000
    gap = np.zeros(int(rate * 0.28), dtype=np.float32)
    for step_id, sentences in todo:
        pieces = []
        for ph in sentences:
            ref = voice[min(len(ph), 510) - 1]
            with torch.no_grad():
                audio = model(ph, ref, speed=1.0)
            pieces += [audio.numpy().astype(np.float32), gap]
        wav = np.concatenate(pieces)
        wav = wav / max(1e-6, float(np.abs(wav).max())) * 0.7  # peak about -3 dB
        pcm = (wav * 32767).astype("<i2")
        with wave.open(str(OUT / f"{step_id}.wav"), "wb") as w:
            w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate); w.writeframes(pcm.tobytes())
        print(f"{step_id}: {len(wav) / rate:.1f}s")


if __name__ == "__main__":
    main()
