"""HTTPS nativo: carrega o certificado configurado ou gera um autoassinado (OpenSSL ou pacote cryptography)."""
import datetime
import ipaddress
import os
import shutil
import ssl
import subprocess
from pathlib import Path

from . import config


def _san_names() -> list:
    names = ["localhost", "127.0.0.1"] + [h for h in config.ALLOWED_HOSTS if h not in ("localhost", "127.0.0.1")]
    return list(dict.fromkeys(names))


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _gen_openssl(cert: Path, key: Path) -> bool:
    exe = shutil.which("openssl")
    if not exe:
        return False
    san = ",".join(("IP:" if _is_ip(n) else "DNS:") + n for n in _san_names())
    cmd = [exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-keyout", str(key), "-out", str(cert), "-days", "825", "-subj", "/CN=CTI Workbench (autoassinado)",
           "-addext", f"subjectAltName={san}", "-addext", "basicConstraints=critical,CA:FALSE",
           "-addext", "extendedKeyUsage=serverAuth"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return r.returncode == 0 and cert.exists() and key.exists()


def _gen_cryptography(cert: Path, key: Path) -> bool:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        return False
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CTI Workbench (autoassinado)")])
    alt = [x509.IPAddress(ipaddress.ip_address(n)) if _is_ip(n) else x509.DNSName(n) for n in _san_names()]
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=825))
         .add_extension(x509.SubjectAlternativeName(alt), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .sign(k, hashes.SHA256()))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    return True


def ensure_cert() -> tuple:
    """Devolve (certificado, chave). Gera um autoassinado se nenhum foi configurado."""
    if config.TLS_CERT or config.TLS_KEY:
        cert, key = Path(config.TLS_CERT).expanduser(), Path(config.TLS_KEY).expanduser()
        if not cert.is_file() or not key.is_file():
            raise RuntimeError(f"Certificado ou chave TLS não encontrados: {cert} / {key}")
        return cert, key
    d = config.DATA_DIR / "tls"
    d.mkdir(parents=True, exist_ok=True)
    cert, key = d / "cert.pem", d / "key.pem"
    if cert.is_file() and key.is_file():
        return cert, key
    if not (_gen_openssl(cert, key) or _gen_cryptography(cert, key)):
        raise RuntimeError("Não foi possível gerar um certificado autoassinado: instale o OpenSSL (ou o pacote Python "
                           "'cryptography'), ou informe um certificado em Configurações → Segurança.")
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    print(f"  Certificado autoassinado gerado em {d} (válido para: {', '.join(_san_names())}).")
    return cert, key


def server_context() -> ssl.SSLContext:
    cert, key = ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!DSS")  # TLS 1.3 usa suas próprias suítes seguras
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def fingerprint() -> str:
    """SHA-256 do certificado em uso (para conferir no navegador)."""
    import hashlib
    cert, _ = ensure_cert()
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))
