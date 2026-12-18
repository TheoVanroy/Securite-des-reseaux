#!/usr/bin/env bash
# Examen Securite des reseaux - Ex6 bonus (Blue team / TP7)
# Genere la capture fournie aux etudiants : incident.pcapng + incident.pcapng.sha256
#   usage (root ou groupe docker) :  bash generer_incident.sh [dossier_de_sortie]
# Scenario : sur le reseau interne de MegaCorp (172.30.0.0/24), un poste deja compromis (172.30.0.66)
# scanne le serveur intranet (172.30.0.20) ; un poste legitime (172.30.0.30) consulte l'intranet avant
# et apres. La capture est prise sur le serveur intranet (comme une sonde du SOC).
# Cible : 22/tcp (banniere SSH) et 80/tcp (HTTP) ouverts, 3306/tcp FILTRE (iptables DROP), le reste ferme.
# Tout se passe dans un reseau Docker jetable, detruit a la fin. Image : nicolaka/netshoot.
set -uo pipefail
OUTDIR="$(realpath -m "${1:-.}")"; mkdir -p "$OUTDIR"
IMG=nicolaka/netshoot; NET=megacorp_exam7
W="$(mktemp -d)"; chmod 777 "$W"; mkdir -p "$W/srv" "$W/cap"; chmod 777 "$W/cap"
printf 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n' > "$W/srv/ssh.txt"
printf 'HTTP/1.0 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<h1>MegaCorp - intranet</h1>\n' > "$W/srv/http.txt"
cleanup(){ docker rm -f ex7-target ex7-cap ex7-client ex7-scan >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
cleanup
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG" >/dev/null
docker network create --subnet 172.30.0.0/24 "$NET" >/dev/null || { echo "reseau 172.30.0.0/24 indisponible"; exit 1; }

docker run -d --name ex7-target --hostname intranet --network "$NET" --ip 172.30.0.20 --cap-add NET_ADMIN \
  -v "$W/srv":/srv:ro "$IMG" bash -c '
    iptables -A INPUT -p tcp --dport 3306 -j DROP
    socat TCP-LISTEN:22,fork,reuseaddr SYSTEM:"cat /srv/ssh.txt; sleep 1" &
    socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:"cat /srv/http.txt" &
    sleep infinity' >/dev/null
sleep 3
docker run -d --name ex7-cap --network container:ex7-target -v "$W/cap":/cap "$IMG" \
  tcpdump -i eth0 -U -w /cap/incident.pcap ip >/dev/null
sleep 3
client(){ docker run --rm --network "$NET" --ip 172.30.0.30 "$IMG" bash -c "$1"; }
client 'for i in 1 2; do curl -s -o /dev/null -w "client HTTP %{http_code}\n" http://172.30.0.20/; sleep 2; done'
sleep 2
docker run --rm --name ex7-scan --network "$NET" --ip 172.30.0.66 "$IMG" nmap -sS -Pn -n 172.30.0.20 | tee "$OUTDIR/nmap_reference.txt"
sleep 2
client 'curl -s -o /dev/null -w "client HTTP %{http_code}\n" http://172.30.0.20/'
sleep 3
docker stop -t 5 ex7-cap >/dev/null
cleanup
editcap -F pcapng "$W/cap/incident.pcap" "$OUTDIR/incident.pcapng"
rm -rf "$W"
cd "$OUTDIR" && sha256sum incident.pcapng | tee incident.pcapng.sha256
