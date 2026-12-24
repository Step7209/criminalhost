<?php
// ============ КОНФИГ ============
define('DB_PATH', getenv('DB_PATH') ?: __DIR__ . '/data/users.db');
define('SERVERS_DIR', getenv('SERVERS_DIR') ?: __DIR__ . '/data/servers');
define('TOKEN_TTL', (int)(getenv('TOKEN_TTL') ?: 604800));

// ============ CORS ============
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') exit;

// ============ БАЗА ============
function db() {
    static $pdo = null;
    if ($pdo) return $pdo;
    if (!is_dir(dirname(DB_PATH))) mkdir(dirname(DB_PATH), 0777, true);
    $pdo = new PDO('sqlite:' . DB_PATH);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS tokens (
            token TEXT PRIMARY KEY,
            user_id INTEGER,
            expires INTEGER
        );
        CREATE TABLE IF NOT EXISTS servers (
            id TEXT PRIMARY KEY,
            user_id INTEGER,
            name TEXT,
            lang TEXT,
            running INTEGER DEFAULT 0,
            pid INTEGER,
            created_at INTEGER
        );
    ");
    return $pdo;
}

// ============ ХЕЛПЕРЫ ============
function json_out($data, $code = 200) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function auth_user() {
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/Bearer\s+(.+)/', $h, $m)) return null;
    $stmt = db()->prepare('SELECT user_id, expires FROM tokens WHERE token = ?');
    $stmt->execute([$m[1]]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row || $row['expires'] < time()) return null;
    return (int)$row['user_id'];
}

function require_auth() {
    $uid = auth_user();
    if (!$uid) json_out(['detail' => 'Не авторизован'], 401);
    return $uid;
}

function make_token($uid) {
    $t = bin2hex(random_bytes(32));
    $stmt = db()->prepare('INSERT INTO tokens (token, user_id, expires) VALUES (?, ?, ?)');
    $stmt->execute([$t, $uid, time() + TOKEN_TTL]);
    return $t;
}

// ============ РОУТЕР ============
$action = $_GET['api'] ?? '';
$input = json_decode(file_get_contents('php://input'), true) ?: [];

switch ($action) {

    case 'register': {
        $email = trim($input['email'] ?? '');
        $password = $input['password'] ?? '';
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) json_out(['detail' => 'Некорректный email'], 400);
        if (strlen($password) < 6) json_out(['detail' => 'Пароль минимум 6 символов'], 400);
        $stmt = db()->prepare('SELECT id FROM users WHERE email = ?');
        $stmt->execute([$email]);
        if ($stmt->fetch()) json_out(['detail' => 'Пользователь уже существует'], 400);
        $stmt = db()->prepare('INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)');
        $stmt->execute([$email, password_hash($password, PASSWORD_DEFAULT), time()]);
        $uid = (int)db()->lastInsertId();
        json_out(['token' => make_token($uid), 'email' => $email]);
    }

    case 'login': {
        $email = trim($input['email'] ?? '');
        $password = $input['password'] ?? '';
        $stmt = db()->prepare('SELECT id, password_hash FROM users WHERE email = ?');
        $stmt->execute([$email]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$user || !password_verify($password, $user['password_hash']))
            json_out(['detail' => 'Неверный email или пароль'], 401);
        json_out(['token' => make_token($user['id']), 'email' => $email]);
    }

    case 'servers': {
        $uid = require_auth();
        $stmt = db()->prepare('SELECT id, name, lang, running FROM servers WHERE user_id = ? ORDER BY created_at DESC');
        $stmt->execute([$uid]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) $r['running'] = (bool)$r['running'];
        json_out($rows);
    }

    case 'create': {
        $uid = require_auth();
        $name = trim($input['name'] ?? 'server');
        if ($name === '') $name = 'server';
        $lang = $input['lang'] ?? 'python';
        $id = substr(bin2hex(random_bytes(4)), 0, 8);
        $dir = SERVERS_DIR . '/' . $id;
        if (!is_dir($dir)) mkdir($dir, 0777, true);
        $stmt = db()->prepare('INSERT INTO servers (id, user_id, name, lang, running, created_at) VALUES (?, ?, ?, ?, 0, ?)');
        $stmt->execute([$id, $uid, $name, $lang, time()]);
        json_out(['id' => $id, 'name' => $name]);
    }

    case 'start': {
        $uid = require_auth();
        $id = $_GET['id'] ?? '';
        $stmt = db()->prepare('SELECT * FROM servers WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $uid]);
        $s = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$s) json_out(['detail' => 'Сервер не найден'], 404);
        $dir = SERVERS_DIR . '/' . $id;
        $main = $s['lang'] === 'python' ? "$dir/main.py" : "$dir/index.js";
        if (!file_exists($main)) json_out(['detail' => 'Загрузите ' . basename($main)], 400);
        $log = "$dir/bot.log";
        $cmd = $s['lang'] === 'python'
            ? "nohup python3 " . escapeshellarg($main) . " > " . escapeshellarg($log) . " 2>&1 & echo $!"
            : "nohup node " . escapeshellarg($main) . " > " . escapeshellarg($log) . " 2>&1 & echo $!";
        $pid = (int)shell_exec($cmd);
        $stmt = db()->prepare('UPDATE servers SET running = 1, pid = ? WHERE id = ?');
        $stmt->execute([$pid, $id]);
        json_out(['ok' => true, 'pid' => $pid]);
    }

    case 'stop': {
        $uid = require_auth();
        $id = $_GET['id'] ?? '';
        $stmt = db()->prepare('SELECT * FROM servers WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $uid]);
        $s = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$s) json_out(['detail' => 'Сервер не найден'], 404);
        if ($s['pid']) {
            shell_exec("kill " . (int)$s['pid'] . " 2>/dev/null");
            shell_exec("pkill -P " . (int)$s['pid'] . " 2>/dev/null");
        }
        $stmt = db()->prepare('UPDATE servers SET running = 0, pid = NULL WHERE id = ?');
        $stmt->execute([$id]);
        json_out(['ok' => true]);
    }

    case 'upload': {
        $uid = require_auth();
        $id = $_POST['id'] ?? '';
        $stmt = db()->prepare('SELECT * FROM servers WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $uid]);
        if (!$stmt->fetch()) json_out(['detail' => 'Сервер не найден'], 404);
        $dir = SERVERS_DIR . '/' . $id;
        if (!is_dir($dir)) mkdir($dir, 0777, true);
        if (!isset($_FILES['files'])) json_out(['detail' => 'Файлы не переданы'], 400);
        $names = [];
        $files = $_FILES['files'];
        for ($i = 0; $i < count($files['name']); $i++) {
            if ($files['error'][$i] !== UPLOAD_ERR_OK) continue;
            $name = basename($files['name'][$i]);
            move_uploaded_file($files['tmp_name'][$i], "$dir/$name");
            $names[] = $name;
        }
        json_out(['files' => $names]);
    }

    case 'files': {
        $uid = require_auth();
        $id = $_GET['id'] ?? '';
        $stmt = db()->prepare('SELECT * FROM servers WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $uid]);
        if (!$stmt->fetch()) json_out(['detail' => 'Сервер не найден'], 404);
        $dir = SERVERS_DIR . '/' . $id;
        $list = is_dir($dir) ? array_values(array_diff(scandir($dir), ['.', '..'])) : [];
        json_out(['files' => $list]);
    }

    case 'download': {
        $uid = require_auth();
        $id = $_GET['id'] ?? '';
        $file = basename($_GET['file'] ?? '');
        $stmt = db()->prepare('SELECT * FROM servers WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $uid]);
        if (!$stmt->fetch()) json_out(['detail' => 'Сервер не найден'], 404);
        $path = SERVERS_DIR . '/' . $id . '/' . $file;
        if (!is_file($path)) json_out(['detail' => 'Файл не найден'], 404);
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $file . '"');
        header('Content-Length: ' . filesize($path));
        readfile($path);
        exit;
    }

    default: json_out(['detail' => 'Неизвестный метод'], 404);
}