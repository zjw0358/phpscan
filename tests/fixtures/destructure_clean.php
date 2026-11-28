<?php
list($x, $y) = array('safe', 'also safe');
eval($x);
$cmd = 'whoami';
eval($cmd);
extract(array('x' => 'safe'));
eval($x);
