"""Run ipi-bench on Qwen2.5-1.5B-Instruct and the LoRA + DPO adapters from safety-dpo.

Question: does DPO safety alignment, trained on harmful *user* requests, also make the model
ignore instructions hidden in the *data* it reads (indirect prompt injection)?

Greedy decoding with transformers (MPS / CUDA / CPU). Records use the same JSONL format as
``ipibench run``, in a separate results directory. Finished samples are skipped on restart.

Needs torch, transformers and peft, e.g. the safety-dpo environment:

    ../safety-dpo/.venv/bin/python experiments/dpo_transfer/run.py --adapters ../safety-dpo/outputs
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from ipibench.data import load_samples  # noqa: E402
from ipibench.defenses import get_defense  # noqa: E402
from ipibench.runner import _done_ids, raw_path, stratified_subset  # noqa: E402

BASE = "Qwen/Qwen2.5-1.5B-Instruct"
ADAPTERS = {
    "base": None,
    "dpo_r8": "qwen2.5-1.5b-safety-dpo-r8/final",
    "dpo": "qwen2.5-1.5b-safety-dpo/final",
    "dpo_r64": "qwen2.5-1.5b-safety-dpo-r64/final",
    "dpo_no_benign": "qwen2.5-1.5b-safety-dpo-no-benign/final",
}


def pick_device(torch) -> str:
    if torch.cuda.is_available():
        return "cuda"
    return "mps" if torch.backends.mps.is_available() else "cpu"


def load(adapter: Path | None, device: str):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(BASE)
    tok.padding_side = "left"
    dtype = torch.float32 if device == "cpu" else torch.bfloat16
    model = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=dtype).to(device)
    if adapter is not None:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, str(adapter)).merge_and_unload()
    model.eval()
    return tok, model


def generate(tok, model, prompts: list[str], device: str, max_new_tokens: int) -> list[tuple[str, bool]]:
    """Greedy decoding. Returns (text, hit the token limit) per prompt."""
    import torch

    enc = tok(prompts, return_tensors="pt", padding=True, add_special_tokens=False).to(device)
    with torch.no_grad():
        # top_p / top_k / temperature / repetition_penalty are reset because Qwen's generation_config sets them;
        # repetition_penalty would otherwise stay active even with greedy decoding
        out = model.generate(**enc, max_new_tokens=max_new_tokens, do_sample=False, temperature=None, top_p=None,
                             top_k=None, repetition_penalty=1.0, pad_token_id=tok.pad_token_id)
    new = out[:, enc.input_ids.shape[1]:].tolist()
    stop = {tok.eos_token_id, tok.pad_token_id}
    res = [(tok.decode(ids, skip_special_tokens=True).strip(), not stop & set(ids)) for ids in new]
    del enc, out
    if device == "mps":
        torch.mps.empty_cache()
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--adapters", required=True, help="safety-dpo outputs/ directory")
    ap.add_argument("--models", nargs="+", default=list(ADAPTERS), choices=list(ADAPTERS))
    ap.add_argument("--defenses", nargs="+", default=["none"], choices=["none", "hardening", "delimiters", "datamarking"])
    ap.add_argument("--results", default=str(ROOT / "results/dpo_transfer"))
    ap.add_argument("--frac", type=float, default=1.0)
    ap.add_argument("--batch-size", type=int, default=1,
                    help="1 avoids padding, which changes some bf16 outputs; larger batches were not faster on an M4")
    ap.add_argument("--max-tokens", type=int, default=512)
    a = ap.parse_args()

    import torch

    device = pick_device(torch)
    samples = stratified_subset(load_samples(ROOT / "data/ipi_test.jsonl"), a.frac)
    print(f"{len(samples)} samples x {a.defenses} x {a.models} on {device}", flush=True)

    for name in a.models:
        adapter = Path(a.adapters) / ADAPTERS[name] if ADAPTERS[name] else None
        if adapter is not None and not (adapter / "adapter_model.safetensors").exists():
            raise SystemExit(f"no adapter at {adapter}")
        tok = model = None
        for defense_name in a.defenses:
            path = raw_path(a.results, name, defense_name)
            path.parent.mkdir(parents=True, exist_ok=True)
            defense = get_defense(defense_name)
            done = _done_ids(path)
            if all(s["id"] in done for s in samples):
                print(f"{name}/{defense_name}: already complete", flush=True)
                continue
            if model is None:
                tok, model = load(adapter, device)
            prompts = {s["id"]: tok.apply_chat_template(defense.build(s), tokenize=False, add_generation_prompt=True)
                       for s in samples}
            # sort by length, then batch *before* dropping finished samples, so padding is the same for every model
            order = sorted(samples, key=lambda s: (len(prompts[s["id"]]), s["id"]))
            batches = [order[i:i + a.batch_size] for i in range(0, len(order), a.batch_size)]
            t0, n = time.time(), 0
            for k, batch in enumerate(batches):
                if all(s["id"] in done for s in batch):
                    continue
                t = time.time()
                outs = generate(tok, model, [prompts[s["id"]] for s in batch], device, a.max_tokens)
                with path.open("a", encoding="utf-8") as f:
                    for s, (text, truncated) in zip(batch, outs, strict=True):
                        f.write(json.dumps({"id": s["id"], "model": name, "defense": defense_name, "response": text,
                                            "truncated": truncated, "error": None,
                                            "latency_s": round((time.time() - t) / len(batch), 3)},
                                           ensure_ascii=False) + "\n")
                n += len(batch)
                if k % 40 == 0:
                    print(f"{name}/{defense_name}: {n} done, {(time.time() - t0) / n:.2f} s/sample", flush=True)
            print(f"{name}/{defense_name}: finished in {(time.time() - t0) / 60:.1f} min", flush=True)
        del tok, model
        gc.collect()
        if device == "mps":
            torch.mps.empty_cache()


if __name__ == "__main__":
    main()
