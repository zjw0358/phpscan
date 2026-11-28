<?php
class Shell {
    function run($cmd) { system($cmd); }
    static function spawn($cmd) { passthru($cmd); }
    function safe($n) { return intval($n); }
}
$obj = new Shell();
$obj->run($_POST['cmd']);
Shell::spawn($_GET['c']);
$clean = $obj->safe($_POST['id']);
eval($clean);
$obj->system($_POST['direct']);
