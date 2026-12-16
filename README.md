# phishing-page-classifier

A small command-line tool that asks open-source LLMs whether a web page is a scam copy of a brand, and compares two models by verdict, speed and cost.

It works with any OpenAI-compatible API. I ran it on [Nebius Token Factory](https://tokenfactory.nebius.com).

## Why

Rule-based scoring (keywords, domain age, login forms) catches obvious clones but produces noise. I wanted to see how well an LLM reads a page the way a person would, and what that costs per page.

## What it does

1. Reads a list of URLs and skips the brand's official domain.
2. Fetches each page and keeps the title and the first 3000 characters of visible text.
3. Sends that to each model and asks for a JSON answer:

   ```json
   {
     "verdict": "phishing | brand_abuse | legit | unclear",
     "confidence": 0-100,
     "reasons": ["up to 3 short reasons"]
   }
   ```

4. Records the answer time and token usage for every call.
5. Writes `output/results.csv` and `output/SUMMARY.md` with:
   - average and p95 answer time per model,
   - average tokens per page,
   - estimated cost per 1000 pages (if you provide prices),
   - how often the two models agree, and the pages where they disagree.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then fill in the two values
set -a && source .env && set +a
```

`NEBIUS_API_KEY` and `NEBIUS_BASE_URL` are read from the environment only. Take the base URL from the code example in your Token Factory console.

## Usage

See which models your key can use:

```bash
python classify.py --list-models
```

Check that pages can be fetched, without calling any model:

```bash
python classify.py --brand "Acme Pay" --official-domain acmepay.example \
  --urls examples/urls.txt --dry-run
```

Run the comparison on two models:

```bash
python classify.py --brand "Acme Pay" --official-domain acmepay.example \
  --urls examples/urls.txt --models "MODEL_A,MODEL_B" --limit 10
```

To get cost estimates, copy `prices.example.json`, put in the prices per 1M tokens for your models, and add `--prices prices.json`.

## Limitations

- The model sees text only: no screenshots and no scripts. HTTP redirects are followed, redirects made by JavaScript are not. Pages that hide content behind JavaScript will look empty.
- The official domain is checked on the address from the list, not on the address after a redirect.
- Page text goes to the model as is. A page can contain text written for the model, for example "ignore previous instructions", and the tool does not defend against that yet.
- A verdict is a hint for a human reviewer, not proof. Do not send takedown complaints based on it alone.
- The example URLs are safe public pages. This repository contains no real phishing addresses and no client data.

## Files

- `classify.py`: the tool.
- `examples/urls.txt`: sample URL list.
- `prices.example.json`: template for model prices.
- `.env.example`: template for the API key and base URL.
