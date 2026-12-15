# Import from configuration.nix. Set the same hostname as in the OIDC callback.
{ pkgs, ... }:
let
  host = "ctx.example.com";
in
{
  virtualisation.docker.enable = true;
  environment.systemPackages = [ pkgs.python3 pkgs.curl pkgs.git ];
  networking.firewall.allowedTCPPorts = [ 80 443 ];

  services.caddy = {
    enable = true;
    extraConfig = builtins.replaceStrings [ "ctx.example.com" ] [ host ]
      (builtins.readFile ../caddy/Caddyfile);
  };
}
