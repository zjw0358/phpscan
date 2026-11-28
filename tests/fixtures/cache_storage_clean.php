<?php
// 键不同不串
apc_store('cmd', $_GET['x']);
eval(apc_fetch('other'));

// 常量写入（独立键，避免与上面的脏写入共享槽）
apc_store('safe', 'whoami');
eval(apc_fetch('safe'));

// 只读未写
eval(apc_fetch('never'));
