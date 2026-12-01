FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --gid 10001 spambot \
    && useradd --uid 10001 --gid spambot --no-create-home spambot \
    && install -d -m 0700 -o spambot -g spambot /app/data
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt aiohttp-socks anthropic
COPY bot.py spam_filter.py llm_check.py check_token.py check_llm.py ./
USER spambot
CMD ["python", "bot.py"]

FROM base AS test
COPY test_*.py ./
COPY fixtures/ fixtures/
CMD ["python", "-m", "unittest", "-v"]

FROM base AS runtime
