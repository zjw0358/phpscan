<?php
function run($p) { system($p); }
run('whoami', $_GET['ignored']);
run(intval($_GET['id']));
