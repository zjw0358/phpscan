<?php
$id = intval($_GET['id']);
system($id);
system('whoami', $_GET['x']);
$cb = $_GET['cb'];
array_map($cb, array(1, 2));
array_map('trim', $_GET['data']);
preg_replace('/x/', $_GET['r'], $s);
preg_replace('/x/e', $_GET['r'], $s);
