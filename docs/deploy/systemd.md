# systemd service

To run vulnboard on a host next to the cluster, for example a management VM or an LXC,
install it as a Podman Quadlet service in one command:

```bash
cd deploy/systemd
./install.sh --kubeconfig ~/.kube/config            # rootless, as your own user
sudo ./install.sh --kubeconfig /root/vb.kubeconfig --lan   # rootful, reachable on the network
./install.sh --demo                                 # try it without a cluster
```

Or without a checkout:

```bash
curl -fsSL https://raw.githubusercontent.com/jwklijnsma/vulnboard/main/deploy/systemd/install.sh \
  | bash -s -- --kubeconfig ~/.kube/config
```

It creates the access token as a Podman secret (once), copies the kubeconfig, writes
the settings file (once; later runs only change what you pass), writes the unit, starts
it, waits until it answers and prints the link with the token. Running it again is safe.

| Option | |
|---|---|
| `--kubeconfig FILE` | the cluster to watch; read-only access to pods is enough |
| `--demo` | synthetic data for 90 apps |
| `--port N` | host port (default 8080) |
| `--lan` | listen on all interfaces instead of 127.0.0.1 |
| `--ollama URL` | Ollama server (default: on this host) |
| `--model NAME` | model for advice |
| `--new-token` | replace the access token |
| `--uninstall` | stop and remove the service; keeps token, settings and data |

## Files

| | Rootless | Rootful |
|---|---|---|
| Unit | `~/.config/containers/systemd/vulnboard.container` | `/etc/containers/systemd/vulnboard.container` |
| Settings | `~/.config/vulnboard/vulnboard.env` | `/etc/vulnboard/vulnboard.env` |
| Kubeconfig | `~/.config/vulnboard/kubeconfig` | `/etc/vulnboard/kubeconfig` |
| Data | volume `vulnboard-data` | volume `vulnboard-data` |
| Logs | `journalctl --user -u vulnboard -f` | `journalctl -u vulnboard -f` |

The settings file is documented line by line in `vulnboard.env.example`. Images update
daily with `podman-auto-update.timer`, which the installer switches on.

## A kubeconfig with only what it needs

```bash
kubectl create namespace vulnboard
kubectl -n vulnboard create serviceaccount vulnboard
kubectl create clusterrole vulnboard-read --verb=get,list --resource=pods
kubectl create clusterrolebinding vulnboard-read --clusterrole=vulnboard-read --serviceaccount=vulnboard:vulnboard
TOKEN=$(kubectl -n vulnboard create token vulnboard --duration=8760h)
kubectl config view --minify --raw \
  | yq ".users[0].user = {\"token\": \"$TOKEN\"}" > vulnboard.kubeconfig
```

Put a TLS proxy (Traefik, Caddy) in front when you use `--lan`.
