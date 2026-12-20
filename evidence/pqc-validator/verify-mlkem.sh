#!/bin/bash
set -euxo pipefail
cd "$(dirname "$0")"
CP="bcprov-jdk18on-1.87.jar:bcpkix-jdk18on-1.87.jar:bcutil-jdk18on-1.87.jar"
javac -cp "$CP" VerifyMLKEMCert.java
java -cp "$CP:." VerifyMLKEMCert
echo "Exit: $?"
