<?php
// 普通模板渲染：这里不写任何代码执行入口
function render_title($title) {
    return htmlspecialchars($title, ENT_QUOTES, 'UTF-8');
}
$name = 'visitor';
echo render_title($name);
?>
