#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Make the PKCS#11 test token: an initialised SoftHSM token and the objects
# the tests name (providers_emulated.rs, the Control Plane's
# test_keyring_providers_emulated.py):
#   brutor-root, brutor-next   AES-256, sensitive, not extractable
#   brutor-extractable         AES-256, extractable (refused by the backend)
#   brutor-sign-p256           an EC P-256 key pair
#   brutor-sign-ed25519        an Ed25519 key pair
# Usage: softhsm-setup.sh <module> <token label> <user PIN>
set -eu
MODULE=$1 TOKEN=$2 PIN=$3
SO_PIN=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
softhsm2-util --init-token --free --label "$TOKEN" --so-pin "$SO_PIN" --pin "$PIN" >/dev/null
p11() { pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login --pin "$PIN" "$@" >/dev/null; }
p11 --keygen --key-type AES:32 --label brutor-root --id 01 --sensitive
p11 --keygen --key-type AES:32 --label brutor-next --id 02 --sensitive
p11 --keygen --key-type AES:32 --label brutor-extractable --id 03 --extractable
p11 --keypairgen --key-type EC:prime256v1 --label brutor-sign-p256 --id 04
p11 --keypairgen --key-type EC:edwards25519 --label brutor-sign-ed25519 --id 05
pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login --pin "$PIN" --list-objects | grep -c "label:" | xargs echo "objects on the token:"
