<?php
// 写 t 读 t：命中
mysqli_query($c, "INSERT INTO t (cmd) VALUES ('".$_GET['a']."')");
$r1 = mysqli_query($c, "SELECT cmd FROM t");
$row1 = mysqli_fetch_assoc($r1);
eval($row1['cmd']);

// UPDATE 写 settings，SELECT 读回
mysqli_query($c, "UPDATE settings SET v='".$_POST['b']."'");
$r2 = mysqli_query($c, "SELECT v FROM settings");
$row2 = mysqli_fetch_assoc($r2);
eval($row2['v']);

// schema 限定 + 反引号
mysqli_query($c, "INSERT INTO `db`.`orders` (v) VALUES ('".$_REQUEST['c']."')");
$r3 = mysqli_query($c, "SELECT v FROM `orders`");
$row3 = mysqli_fetch_assoc($r3);
eval($row3['v']);

// JOIN 里涉及被写表
mysqli_query($c, "INSERT INTO items (v) VALUES ('".$_GET['d']."')");
$r4 = mysqli_query($c, "SELECT * FROM users JOIN items ON users.id=items.uid");
$row4 = mysqli_fetch_assoc($r4);
eval($row4['v']);
