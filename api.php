<?php
// Trinify admin API for XAMPP (PHP + MySQL). Put this file next to index.html.
session_start();
header('Content-Type: application/json');

// Change these if your MySQL user or password is different (XAMPP default: root, no password)
$db = new PDO('mysql:host=localhost;dbname=school_enrollment_db;charset=utf8mb4', 'root', '12345', [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
]);

function out($data, $code = 200) { http_response_code($code); echo json_encode($data); exit; }

$STAFF = [1, 2, 3]; // role_id: 1 Admin, 2 Registrar, 3 Finance (4 Student is blocked)
$body = json_decode(file_get_contents('php://input'), true) ?: [];
$action = $_GET['action'] ?? '';

// Tables the admin site may use: table => [primary key, columns it may write]
$TABLES = [
    'users'          => ['user_id', ['username', 'email']],
    'academic_terms' => ['term_id', ['school_year', 'semester', 'start_date', 'end_date', 'enrollment_open']],
    'courses'        => ['course_id', ['course_code', 'course_name', 'description', 'is_active']],
    'sections'       => ['section_id', ['course_id', 'term_id', 'section_name', 'year_level', 'capacity']],
    'students'       => ['student_id', ['student_id', 'user_id', 'course_id', 'first_name', 'middle_name', 'last_name', 'sex', 'email', 'phone', 'address', 'year_level', 'student_status']],
    'enrollments'    => ['enrollment_id', ['student_id', 'term_id', 'application_date', 'status', 'reviewed_by', 'reviewed_at', 'remarks']],
];

try {
    // ---- Login (the only request allowed without a session) ----
    if ($action === 'login') {
        $s = $db->prepare('SELECT * FROM users WHERE email = ? AND is_active = 1');
        $s->execute([strtolower(trim($body['email'] ?? ''))]);
        $u = $s->fetch();
        if (!$u || !password_verify($body['pass'] ?? '', $u['password_hash'])) out(['error' => 'Incorrect email address or password.'], 401);
        if (!in_array((int)$u['role_id'], $STAFF)) out(['error' => 'Student accounts cannot sign in here. Please use the Trinify Student app.'], 403);
        session_regenerate_id(true);
        $_SESSION['uid'] = $u['user_id'];
        unset($u['password_hash']);
        out($u);
    }

    // ---- Everything below needs a signed-in staff account ----
    if (empty($_SESSION['uid'])) out(['error' => 'Please log in.'], 401);
    $s = $db->prepare('SELECT user_id, role_id, username, email, is_active FROM users WHERE user_id = ? AND is_active = 1');
    $s->execute([$_SESSION['uid']]);
    $me = $s->fetch();
    if (!$me || !in_array((int)$me['role_id'], $STAFF)) { session_destroy(); out(['error' => 'Please log in.'], 401); }

    if ($action === 'me') out($me);
    if ($action === 'logout') { session_destroy(); out(['ok' => true]); }
    if ($action === 'password') {
        $s = $db->prepare('SELECT password_hash FROM users WHERE user_id = ?');
        $s->execute([$me['user_id']]);
        if (!password_verify($body['cur'] ?? '', $s->fetchColumn())) out(['error' => 'Current password is incorrect.'], 400);
        if (strlen($body['nw'] ?? '') < 6) out(['error' => 'New password needs at least 6 characters.'], 400);
        $db->prepare('UPDATE users SET password_hash = ? WHERE user_id = ?')->execute([password_hash($body['nw'], PASSWORD_DEFAULT), $me['user_id']]);
        out(['ok' => true]);
    }

    // ---- Table requests: GET / POST / PATCH / DELETE ----
    $t = $_GET['table'] ?? '';
    if (!isset($TABLES[$t])) out(['error' => 'Unknown table.'], 404);
    [$pk, $cols] = $TABLES[$t];
    $id = $_GET['id'] ?? null;
    $method = $_SERVER['REQUEST_METHOD'];
    $data = array_intersect_key($body, array_flip($cols));
    foreach ($data as $k => $v) if ($v === '') $data[$k] = null; // empty optional fields become NULL

    // Staff can only read users and edit their own profile
    if ($t === 'users' && $method !== 'GET' && !($method === 'PATCH' && $id == $me['user_id'])) out(['error' => 'Not allowed.'], 403);

    if ($method === 'GET') {
        $select = $t === 'users' ? 'user_id, role_id, username, email, is_active' : '*';
        out($db->query("SELECT $select FROM $t ORDER BY $pk")->fetchAll());
    }
    if ($method === 'POST') {
        if (!$data) out(['error' => 'No data sent.'], 400);
        $keys = array_keys($data);
        $db->prepare("INSERT INTO $t (" . implode(',', $keys) . ") VALUES (" . implode(',', array_fill(0, count($keys), '?')) . ")")
           ->execute(array_values($data));
        $newId = $data[$pk] ?? $db->lastInsertId();
        $s = $db->prepare("SELECT * FROM $t WHERE $pk = ?");
        $s->execute([$newId]);
        out($s->fetch(), 201);
    }
    if ($id === null) out(['error' => 'Missing id.'], 400);
    if ($method === 'PATCH') {
        if (!$data) out(['error' => 'No data sent.'], 400);
        $set = implode(',', array_map(fn($c) => "$c = ?", array_keys($data)));
        $db->prepare("UPDATE $t SET $set WHERE $pk = ?")->execute([...array_values($data), $id]);
        out(['ok' => true]);
    }
    if ($method === 'DELETE') {
        $db->prepare("DELETE FROM $t WHERE $pk = ?")->execute([$id]);
        out(['ok' => true]);
    }
    out(['error' => 'Method not allowed.'], 405);
} catch (PDOException $e) {
    $msg = $e->getCode() === '23000'
        ? 'This conflicts with existing records (a duplicate value, or the record is still in use).'
        : 'Database error: ' . $e->getMessage();
    out(['error' => $msg], 400);
}
