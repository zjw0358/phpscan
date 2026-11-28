<?php
$arr['cmd'] = $_GET['x'];
extract($arr);
eval($cmd);
list($a, $b) = $_GET;
eval($a);
eval($b);
list($x, $y) = array($_POST['cmd'], 'safe');
eval($x);
eval($y);
extract($_POST);
eval($wild);
