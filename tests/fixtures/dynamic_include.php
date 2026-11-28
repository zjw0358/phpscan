<?php
$mod = $_GET['m'];
include 'tpl/' . $mod . '.php';
require $_POST['file'];
include_once 'header.php';
require_once 'DISCUZ_ROOT/inc/common.php';
