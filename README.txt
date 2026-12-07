The edge tunnel implementation based on Cloudflare Worker, and using VLESS as the
proxy protocol.

 > Support NAT64/ProxyIP to bypass Cloudflare CDN network restrictions.
 > UDP only support DNS 53 port.
 > Flow control can be used to alleviate CPU time limits.
 > Supported transport stream modes: WebSocket and XHTTP stream-one (grpc).

Variable

 opt_uuid      -- vless userid
 opt_dohurl    -- used for UDP:53 dns query (DoH)
 opt_proxy     -- proxy url parameter
 opt_flowu_ctl -- flow upload control threshold (byte/K/M)
 opt_flowd_ctl -- flow download control threshold (byte/K/M)

 opt_proxy < env.opt_proxy < url proxy -- empty disable proxy

  proxyip://[<addr>[:<port>]]/[prefix64=<prefix>]/[all=[1]]
  http://<addr>[:<port>]/[user=username]/[pass=password]/[all=[1]]
  https://<addr>[:<port>]/[user=username]/[pass=password]/[all=[1]]
  socks5://<addr>[:<port>]/[user=username]/[pass=password]/[all=[1]]

   all=1             -- global proxy all traffic
   user=username     -- proxy authentication username
   pass=password     -- proxy authentication password
   prefix64=<prefix> -- nat64 prefix address

 NAT64 conversion failed, auto downgrade: prefix64 -> proxyip -> direct

 opt_flowu_ctl < env.opt_flowu_ctl < url flowu_ctl -- empty value default
 opt_flowd_ctl < env.opt_flowd_ctl < url flowd_ctl -- empty value default

 ws_path config prefix64: /?ed=2048&proxy=proxyip:///prefix64=2602:fc59:11:64::
 ws_path config proxyip: /?ed=2048&proxy=proxyip://172.71.218.190
 xhttp_path: /xhttp/

Licenses

 GPLv3

Copyright

 2025-2026 - Public Free Software
