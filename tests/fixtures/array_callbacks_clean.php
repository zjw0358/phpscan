<?php
class CleanShell {
    function run($c) { system($c); }
}
$o = new CleanShell();
call_user_func(array($o, 'run'), 'whoami');
call_user_func(array($o, 'missing'), $_GET['x']);
