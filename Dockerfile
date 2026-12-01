# CTI Workbench — imagem do servidor
FROM python:3.12-slim

# openssl: gera o certificado autoassinado quando nenhum certificado é informado
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin cti

WORKDIR /app
COPY --chown=root:root run.py ./
COPY --chown=root:root cti_agent ./cti_agent

# Dados persistentes (banco, base ATT&CK, certificados e .env salvo pelo site) ficam no volume /data
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CTI_HOST=0.0.0.0 \
    CTI_PORT=8765 \
    CTI_DATA_DIR=/data \
    CTI_ENV_FILE=/data/.env \
    CTI_TLS=on

RUN mkdir -p /data && chown cti:cti /data
VOLUME ["/data"]
USER cti
EXPOSE 8765

# /healthz é público; com TLS o teste aceita o certificado autoassinado
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,ssl,urllib.request as u; s='https' if os.environ.get('CTI_TLS','off').lower() in ('on','1','true') else 'http'; u.urlopen(f'{s}://localhost:'+os.environ.get('CTI_PORT','8765')+'/healthz', timeout=4, context=ssl._create_unverified_context() if s=='https' else None)" || exit 1

CMD ["python", "run.py"]
