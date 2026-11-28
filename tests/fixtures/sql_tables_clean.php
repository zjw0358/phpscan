<?php
// 写 logs 读 users：表不同不串
mysqli_query($c, "INSERT INTO logs (cmd) VALUES ('".$_GET['a']."')");
$r1 = mysqli_query($c, "SELECT cmd FROM users");
$row1 = mysqli_fetch_assoc($r1);
eval($row1['cmd']);

// 常量写入，读回不脏
mysqli_query($c, "INSERT INTO t (v) VALUES ('ok')");
$r2 = mysqli_query($c, "SELECT v FROM t");
$row2 = mysqli_fetch_assoc($r2);
eval($row2['v']);
