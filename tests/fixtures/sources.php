<?php
// 函数型污点源：返回值本身来自外部，不经过 superglobal 变量
$raw = file_get_contents('php://input');
eval($raw);

system(file_get_contents('php://input'));

$cmd = getenv('HTTP_X_CMD');
system($cmd);

system(getenv());

$payload = unserialize('s:10:"phpinfo();";');
eval($payload);

// 负样本：普通文件读不算外部输入；强净化后不报
system(file_get_contents('/etc/passwd'));
system(intval(file_get_contents('php://input')));
