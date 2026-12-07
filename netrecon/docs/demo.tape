# Records docs/demo.gif with VHS (https://github.com/charmbracelet/vhs).
# Run `just demo`, which starts the lab and builds the image first.
#
# The scan runs from the NetRecon container on the lab's internal Docker
# network, so no traffic leaves the machine.

Output docs/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1180
Set Height 720
Set Padding 18
Set Theme "Dracula"
Set TypingSpeed 35ms
Set PlaybackSpeed 1.0

# Hidden setup: a short `netrecon` function that runs the image on the lab network.
Hide
Type "function netrecon { docker run --rm --network netrecon-lab_lab -v ${PWD}/lab:/lab:ro -v ${PWD}/reports:/reports netrecon:lab @args }" Enter
Type "Clear-Host" Enter
Sleep 500ms
Show

Type "# Targets outside the scope file are refused before any packet is sent" Enter
Sleep 400ms
Type "netrecon scan --scope-file /lab/scope.lab.yaml -t 8.8.8.8 -p 53" Enter
Sleep 2.5s

Type "# Scan the Docker lab: ports, services, TLS and findings" Enter
Sleep 400ms
Type "netrecon scan --scope-file /lab/scope.lab.yaml -t 172.28.0.10,172.28.0.11,172.28.0.12,172.28.0.13,172.28.0.14 -p 21,80,443,2222,3306,6379,8443 -o /reports/demo.json" Enter
Sleep 7s
