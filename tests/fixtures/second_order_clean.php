<?php
// 写入 a 读出 b：路径不同，不应串污点
file_put_contents('/tmp/a.txt', $_GET['x']);
eval(file_get_contents('/tmp/b.txt'));

// 句柄写入 a 读出 b
$fh = fopen('/tmp/c.txt', 'w');
fwrite($fh, $_POST['c']);
eval(file_get_contents('/tmp/d.txt'));

// 没有对应写入的读取保持干净
eval(file_get_contents('/tmp/orphan.txt'));

// SQL 写入的是常量，查询读出不算脏
mysqli_query($c, "INSERT INTO t (cmd) VALUES ('whoami')");
$r = mysqli_query($c, "SELECT cmd FROM t");
$row = mysqli_fetch_assoc($r);
eval($row['cmd']);
