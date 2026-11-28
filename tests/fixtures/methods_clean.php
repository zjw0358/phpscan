<?php
class Clean {
    function run($cmd) { system($cmd); }
}
$obj = new Clean();
$obj->run('whoami');
$obj->run(intval($_GET['id']));
