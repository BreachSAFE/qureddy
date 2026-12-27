#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# #2038. Disposable Anvil -> one-wei transfer -> wallet CLI -> linked observations
#   recipient   before -> after          same displayed ETH, different exact wei
#   sender      before -> after -> repeat   new nonce and balance, then stable

wallet_rpc() {
    local request
    kill -0 "$service_pid" || die 'The disposable Anvil process exited'
    request=$(jq -nc --arg method "$1" --argjson params "$2" \
        '{jsonrpc:"2.0", id:1, $method, $params}') || die "Invalid parameters for $1"
    curl --disable --noproxy '*' --max-time 5 -fsS -H 'Content-Type: application/json' \
        --data "$request" "$QUREDDY_ETH_RPC" |
        jq -erc 'select(.jsonrpc == "2.0" and .id == 1 and .error == null) | .result' ||
        die "Local Anvil RPC failed for $1"
}

wallet_transfer() {
    local params hash
    params=$(jq -nc --arg from "$1" --arg to "$2" '[{$from, $to, value:"0x1"}]')
    hash=$(wallet_rpc eth_sendTransaction "$params")
    [[ $hash =~ ^0x[[:xdigit:]]{64}$ ]] || die 'Invalid Anvil transaction hash'
    wallet_rpc eth_getTransactionReceipt "[\"$hash\"]" |
        jq -e --arg hash "$hash" '.transactionHash == $hash and .status == "0x1"' >/dev/null ||
        die 'Anvil did not confirm the one-wei transfer'
}

# Follow the finding link first. A matching but unreferenced observation cannot
# establish that the exported finding cites the measured account state.
wallet_observations() {
    jq -e --arg account "$2" --arg nonce "$3" --arg wei "$4" --arg rpc "$QUREDDY_ETH_RPC" '
        def only: if length == 1 then .[0] else error("expected a unique link") end;
        def linked($type; $values):
            ([.findings[] | select(.rule_id == "wallet." + $type)] | only) as $f |
            ($f.evidence_ids | only) as $id |
            ([.evidence[] | select(.id == $id)] | only) as $e |
            select($e.asset_id == $f.asset_id and $f.asset_id == .assets[0].id and
                $e.evidence_type == $type and $e.source == "rpc" and
                $e.observation_type == "observed" and $e.failure_category == null and
                ($values == null or ($e.notes | map(select(startswith("value=")))) == $values) and
                ($id | startswith("qr-ev-")) and ($f.id | startswith("qr-finding-")) and
                ($e.identity_hash | test("^[0-9a-f]{64}$")) and
                ($f.finding_hash | test("^[0-9a-f]{64}$"))) |
            {finding:[$f.id, $f.finding_hash], title:$f.title, id:$id, hash:$e.identity_hash};
        select(.scan.status == "completed" and .target.scheme == "eth" and
            (.target.subject | ascii_downcase) == $account and
            ("http://" + .target.host + ":" + (.target.port | tostring)) == $rpc) |
        {kind:linked("account.kind"; null), nonce:linked("account.nonce"; ["value=" + $nonce]),
         balance:linked("balance"; ["value=" + $wei + " wei"]), $wei} |
        select(.kind.title == "account.kind: eoa" and .nonce.title == "account.nonce: " + $nonce)
    ' "$work/$1/scan.json" >"$work/$1.observations" ||
        die "$1 #2038 did not link the expected live RPC observations"
}

wallet_account() {
    # A shared RPC host cannot identify the account. ETH has no Esplora page
    # measurement, so reporting a complete page (truncated=false) is incorrect.
    (
        cd "$work/$1"
        jq -e --slurpfile events scan.ocsf.jsonl --slurpfile sarif scan.sarif \
            --slurpfile lines scan.jsonl --slurpfile cbom scan.cdx.json '
            .target.subject as $subject | ("eth:" + $subject) as $id |
            .assets[0].locator == $id and $cbom[0].metadata.component.name == $subject and
            all($events[]; .resources[0].uid == $id) and
            all($sarif[0].runs[0].results[];
                .locations[0].physicalLocation.artifactLocation.uri == $id) and
            (.summary | has("truncated") | not) and ($lines[-1] | has("truncated") | not)
        ' scan.json >/dev/null || die "$1 incorrect account or invented pagination result"
    )
}

wallet_capture() {
    local label=$1 account=$2 nonce=$3 params amount
    params="[\"$account\",\"latest\"]"
    [[ $(wallet_rpc eth_getTransactionCount "$params") == "0x$nonce" ]] ||
        die "$label has an unexpected live nonce"
    # A one-wei increment at one ETH fits a signed shell integer but rounds
    # away in a double. Keep decimal wei as text throughout jq comparisons.
    amount=$(wallet_rpc eth_getBalance "$params")
    [[ $amount =~ ^0x[[:xdigit:]]{1,15}$ ]] || die "$label has an invalid live balance"
    printf -v amount '%d' "$amount"
    run_bundle "$label" wallet "$account" --type ethereum
    wallet_observations "$label" "$account" "$nonce" "$amount"
    wallet_account "$label"
}

wallet_compare() {
    jq -es '
        def changed($a; $b): $a.id != $b.id and $a.hash != $b.hash;
        def transfer($a; $b):
            $a.wei == "1000000000000000000" and $a.wei != $b.wei and
            $a.kind == $b.kind and $a.nonce.finding == $b.nonce.finding and
            $a.balance.finding == $b.balance.finding and changed($a.balance; $b.balance);
        . as [$r0, $r1, $s0, $s1, $repeat] |
        length == 5 and transfer($r0; $r1) and transfer($s0; $s1) and
        $r1.wei == "1000000000000000001" and $r0.nonce == $r1.nonce and
        $r0.balance.title == "balance: 1.00000000 ETH" and $r0.balance.title == $r1.balance.title and
        changed($s0.nonce; $s1.nonce) and $s1 == $repeat
    ' "$work"/wallet-recipient-{before,after}.observations \
      "$work"/wallet-sender-{before,after,repeat}.observations >/dev/null ||
        die '#2038 wallet evidence or finding identities failed the transfer and repeat checks'
}

test_wallet() {
    local port accounts sender recipient
    local -x QUREDDY_ETH_RPC NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
    # Ignore inherited provider settings and discard Anvil startup key material.
    env -i HOME="$work" PATH="$PATH" "$anvil" --host 127.0.0.1 --port 0 --no-cors \
        --chain-id 31337 --accounts 2 --balance 1 --mnemonic-random >/dev/null 2>&1 &
    service_pid=$!
    port=$(wait_for_port "$service_pid")
    QUREDDY_ETH_RPC="http://127.0.0.1:$port"
    [[ $(wallet_rpc eth_chainId '[]') == 0x7a69 ]] || die 'Expected Anvil chain 31337'
    accounts=$(wallet_rpc eth_accounts '[]')
    jq -e 'length == 2 and .[0] != .[1] and all(.[]; test("^0x[0-9a-f]{40}$"))' \
        <<<"$accounts" >/dev/null || die 'Expected two disposable Anvil accounts'
    sender=$(jq -r '.[0]' <<<"$accounts")
    recipient=$(jq -r '.[1]' <<<"$accounts")
    wallet_capture wallet-recipient-before "$recipient" 0
    wallet_capture wallet-sender-before "$sender" 0
    wallet_transfer "$sender" "$recipient"
    wallet_capture wallet-recipient-after "$recipient" 0
    wallet_capture wallet-sender-after "$sender" 1
    wallet_capture wallet-sender-repeat "$sender" 1
    wallet_compare
    say "PASS  #2038 exact wei, nonce change and stable linked identities on repeat"
}
