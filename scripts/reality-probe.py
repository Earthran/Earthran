from concurrent.futures import ThreadPoolExecutor
import ipaddress, json, socket, ssl, statistics, time
# DNS chooses regional/anycast edges. Probe only these named public endpoints, never IP ranges.
CANDIDATES = [
 'www.microsoft.com','www.cloudflare.com','www.amd.com','www.intel.com',
 'www.nvidia.com','www.samsung.com','dl.google.com','www.amazon.com',
 'www.apple.com','www.bing.com','www.google.com','www.youtube.com',
 'www.wikipedia.org','www.mozilla.org','www.firefox.com','www.python.org',
 'www.debian.org','www.ubuntu.com','www.kernel.org','www.freebsd.org',
 'www.digitalocean.com','www.vultr.com','www.linode.com','www.akamai.com',
 'www.fastly.com','www.gandi.net','www.ovhcloud.com','www.scaleway.com',
 'www.ionos.com','www.contabo.com','www.bbc.co.uk','www.gov.uk',
 'www.theguardian.com','www.telegraph.co.uk','www.bt.com','www.vodafone.co.uk',
 'www.leaseweb.com','www.transip.nl','www.hetzner.com','www.netcup.com']
CONTEXT = ssl.create_default_context()
CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_3
CONTEXT.maximum_version = ssl.TLSVersion.TLSv1_3
CONTEXT.set_alpn_protocols(['h2'])
CONTEXT.set_ecdh_curve('X25519')
def probe(host):
    try:
        dns_start = time.monotonic()
        resolved = socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(item[4][0] for item in resolved))
        if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
            raise ValueError('Non-public DNS address')
        # Match usual IPv4 preference on these VPS deployments, with IPv6 fallback.
        addresses.sort(key=lambda ip: ':' in ip)
        dns_ms = round((time.monotonic()-dns_start)*1000,1)
        for address in addresses[:2]:
            try:
                samples=[]; tcp_samples=[]; tls_samples=[]
                for _ in range(2):
                    start=time.monotonic()
                    with socket.create_connection((address,443),timeout=3) as raw:
                        connected=time.monotonic()
                        with CONTEXT.wrap_socket(raw,server_hostname=host,do_handshake_on_connect=False) as secure:
                            secure.do_handshake()
                            finished=time.monotonic()
                            if secure.version()!='TLSv1.3' or secure.selected_alpn_protocol()!='h2':
                                raise ValueError('TLS1.3 / h2 verification failed')
                            cert=secure.getpeercert()
                    tcp_samples.append(round((connected-start)*1000,1))
                    tls_samples.append(round((finished-connected)*1000,1))
                    samples.append(round((finished-start)*1000,1))
                return dict(target=host,ip=address,ok=True,tls='1.3',alpn='h2',keyExchange='X25519',
                    dnsMs=dns_ms,tcpMs=round(statistics.median(tcp_samples),1),tlsMs=round(statistics.median(tls_samples),1),
                    samples=samples,latency=round(statistics.median(samples),1),expiry=cert.get('notAfter',''))
            except (OSError,ValueError):
                continue
        raise ValueError('Two verified handshakes were not completed')
    except Exception:
        return dict(target=host,ok=False,error='DNS / TCP / TLS1.3 / h2 verification failed')
if __name__=='__main__':
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows=list(pool.map(probe,CANDIDATES))
    rows.sort(key=lambda row:(not row['ok'],row.get('latency',999999)))
    print('EARTHRAN_SCAN='+json.dumps(rows,separators=(',',':')))
