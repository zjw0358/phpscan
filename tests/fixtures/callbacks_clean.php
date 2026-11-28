<?php
call_user_func('strlen', $_GET['x']);
call_user_func('system', 'whoami');
array_map('htmlspecialchars', $_GET);
