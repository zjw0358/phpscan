<?php
class Shell {
    var $cmd;
    function run() { eval($this->cmd); }
    function exec() { system($this->cmd); }
    function set($c) { $this->cmd = $c; }
}

// 对象句柄赋值：$b 与 $a 指向同一实例，属性槽共享
$a = new Shell();
$b = $a;
$a->cmd = $_GET['x'];
eval($b->cmd);

// setter 写入 $this->cmd，run() 在同一实例上读到并 eval
$c = new Shell();
$c->set($_POST['c']);
$c->run();

// 危险系统调用同样按属性槽传播
$d = new Shell();
$d->set($_REQUEST['s']);
$d->exec();

// 返回值干净：属性 sink 不应把方法返回值也标脏
$e = new Shell();
$e->set($_GET['v']);
$r = $e->run();
eval($r);
