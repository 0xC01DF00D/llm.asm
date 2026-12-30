; ============================================================================
; net/tunnel_defs.inc - bare-metal Cloudflare tunnel constants
; ============================================================================
; Shared by net/udp_dhcp.inc (UDP dispatch) and net/tunnel_bm.inc.
%ifndef TUNNEL_DEFS
%define TUNNEL_DEFS

%define TBM_NCONN       4
%define TBM_PORT_BASE   41000
%define TBM_EDGE_PORT   7844
%define TBM_EDGE_IP     0x2FC029C6      ; 198.41.192.47 (network-order bytes)
%define TBM_CAP         2048

%endif ; TUNNEL_DEFS
