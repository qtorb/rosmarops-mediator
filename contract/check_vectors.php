<?php
// Cross-check of the witness.v1 vectors with PHP's bundled libsodium, as the app would.
$v = json_decode(file_get_contents($argv[1]), true);
$d = fn($s) => base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4));
$ok = true;
// 1. The app verifies the install's signature on a head.
$h = $v['head_request'];
$m = "rosmarops-witness-v1/head\n" . implode("\n", [$h['install_id'], $h['seq'], $h['head'], $h['kind'], $h['mediator_time']]);
$ok &= bin2hex($m) === $v['head_message_hex'];
$ok &= sodium_crypto_sign_verify_detached($d($h['sig']), $m, $d($h['install_key']));
// 2. The app signs the receipt; Ed25519 is deterministic, so the signature must match.
$kp = sodium_crypto_sign_seed_keypair(hex2bin($v['witness_seed_hex']));
$r = $v['receipt_response']['receipt'];
$rm = "rosmarops-witness-v1/receipt\n" . implode("\n", [$r['install_id'], $r['seq'], $r['head'], $r['kind'], $r['mediator_time'], $r['received_at'], $r['key_id']]);
$ok &= bin2hex($rm) === $v['receipt_message_hex'];
$sig = sodium_crypto_sign_detached($rm, sodium_crypto_sign_secretkey($kp));
$ok &= rtrim(strtr(base64_encode($sig), '+/', '-_'), '=') === $v['receipt_response']['sig'];
$ok &= substr(hash('sha256', sodium_crypto_sign_publickey($kp)), 0, 16) === $v['witness_key_id'];
// 3. List and delete requests.
$l = $v['list_request'];
$ok &= sodium_crypto_sign_verify_detached($d($l['sig']), "rosmarops-witness-v1/list\n{$l['install_id']}\n{$l['since_seq']}\n{$l['now']}", $d($h['install_key']));
$x = $v['delete_request'];
$ok &= sodium_crypto_sign_verify_detached($d($x['sig']), "rosmarops-witness-v1/delete\n{$x['install_id']}\n{$x['now']}", $d($h['install_key']));
echo $ok ? "php sodium: all vectors match\n" : "php sodium: MISMATCH\n";
exit($ok ? 0 : 1);
