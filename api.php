<?php
declare(strict_types=1);

// Trinify API: PHP + Supabase PostgreSQL (PDO). Never put database credentials here.
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
session_name('trinify_session');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');
header('Cache-Control: no-store');

function respond(array $data, int $status = 200): never {
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function fail(string $message, int $status = 400): never { respond(['error' => $message], $status); }
function body(): array {
    $raw = file_get_contents('php://input');
    if ($raw === '' || $raw === false) return [];
    $data = json_decode($raw, true);
    if (!is_array($data)) fail('Invalid JSON request body.');
    return $data;
}
function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $url = getenv('DATABASE_URL');
    if (!$url) fail('Server database is not configured. Add DATABASE_URL in Render environment variables.', 500);
    $parts = parse_url($url);
    if (!$parts || empty($parts['host']) || empty($parts['user']) || !array_key_exists('pass', $parts)) {
        fail('DATABASE_URL is invalid. Use the Supabase PostgreSQL connection string.', 500);
    }
    $host = $parts['host'];
    $port = $parts['port'] ?? 5432;
    $database = isset($parts['path']) ? ltrim($parts['path'], '/') : 'postgres';
    $username = rawurldecode($parts['user']);
    $password = rawurldecode($parts['pass']);
    $dsn = sprintf('pgsql:host=%s;port=%d;dbname=%s;sslmode=require', $host, $port, $database);
    try {
        $pdo = new PDO($dsn, $username, $password, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        return $pdo;
    } catch (Throwable $e) {
        error_log('Trinify database connection failed: ' . $e->getMessage());
        fail('Could not connect to the database. Check DATABASE_URL in Render.', 500);
    }
}
function currentUser(): ?array {
    if (empty($_SESSION['uid'])) return null;
    $stmt = db()->prepare('SELECT user_id, role_id, username, email, is_active FROM users WHERE user_id = :id');
    $stmt->execute(['id' => $_SESSION['uid']]);
    $user = $stmt->fetch();
    if (!$user || !in_array((int)$user['role_id'], [1, 2, 3], true) || !in_array($user['is_active'], [true, 1, '1', 't', 'true'], true)) {
        $_SESSION = [];
        session_regenerate_id(true);
        return null;
    }
    $user['user_id'] = (int)$user['user_id'];
    $user['role_id'] = (int)$user['role_id'];
    return $user;
}

$tables = [
    'users' => [
        'pk' => 'user_id', 'columns' => ['username', 'email'],
        'select' => 'user_id, role_id, username, email, is_active, created_at',
    ],
    'academic_terms' => [
        'pk' => 'term_id', 'columns' => ['school_year', 'semester', 'start_date', 'end_date', 'enrollment_open'],
        'select' => '*',
    ],
    'courses' => [
        'pk' => 'course_id', 'columns' => ['course_code', 'course_name', 'description', 'is_active'],
        'select' => '*',
    ],
    'sections' => [
        'pk' => 'section_id', 'columns' => ['course_id', 'term_id', 'section_name', 'year_level', 'capacity'],
        'select' => '*',
    ],
    'students' => [
        'pk' => 'student_id', 'columns' => ['user_id', 'course_id', 'first_name', 'middle_name', 'last_name', 'sex', 'email', 'phone', 'address', 'year_level', 'student_status'],
        'select' => '*',
    ],
    'enrollments' => [
        'pk' => 'enrollment_id', 'columns' => ['student_id', 'term_id', 'application_date', 'status', 'reviewed_by', 'reviewed_at', 'remarks'],
        'select' => '*',
    ],
];

try {
    $action = $_GET['action'] ?? '';
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

    if ($action === 'login' && $method === 'POST') {
        $input = body();
        $email = strtolower(trim((string)($input['email'] ?? '')));
        $password = (string)($input['pass'] ?? '');
        if ($email === '' || $password === '') fail('Enter your email and password.', 422);
        $stmt = db()->prepare('SELECT user_id, role_id, username, email, password_hash, is_active FROM users WHERE lower(email) = :email LIMIT 1');
        $stmt->execute(['email' => $email]);
        $user = $stmt->fetch();
        $active = $user && in_array($user['is_active'], [true, 1, '1', 't', 'true'], true);
        if (!$user || !$active || !in_array((int)$user['role_id'], [1, 2, 3], true) || !password_verify($password, $user['password_hash'])) {
            fail('Invalid email or password, or this account does not have staff access.', 401);
        }
        session_regenerate_id(true);
        $_SESSION['uid'] = (int)$user['user_id'];
        respond(['user_id' => (int)$user['user_id'], 'role_id' => (int)$user['role_id'], 'username' => $user['username'], 'email' => $user['email']]);
    }

    if ($action === 'logout' && $method === 'POST') {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', ['expires' => time() - 42000, 'path' => $p['path'], 'domain' => $p['domain'], 'secure' => $p['secure'], 'httponly' => $p['httponly'], 'samesite' => $p['samesite'] ?? 'Lax']);
        }
        session_destroy();
        respond(['ok' => true]);
    }

    if ($action === 'me' && $method === 'GET') {
        $user = currentUser();
        if (!$user) fail('Not signed in.', 401);
        respond($user);
    }

    $user = currentUser();
    if (!$user) fail('Please log in first.', 401);

    if ($action === 'password' && $method === 'POST') {
        $input = body();
        $current = (string)($input['cur'] ?? '');
        $new = (string)($input['nw'] ?? '');
        if (strlen($new) < 6) fail('New password must contain at least 6 characters.', 422);
        $stmt = db()->prepare('SELECT password_hash FROM users WHERE user_id = :id');
        $stmt->execute(['id' => $user['user_id']]);
        $hash = $stmt->fetchColumn();
        if (!$hash || !password_verify($current, $hash)) fail('Current password is incorrect.', 403);
        $stmt = db()->prepare('UPDATE users SET password_hash = :hash WHERE user_id = :id');
        $stmt->execute(['hash' => password_hash($new, PASSWORD_DEFAULT), 'id' => $user['user_id']]);
        respond(['ok' => true]);
    }

    $table = $_GET['table'] ?? '';
    if (!isset($tables[$table])) fail('Unknown table.', 404);
    $config = $tables[$table];
    $pk = $config['pk'];

    if ($method === 'GET') {
        $stmt = db()->query('SELECT ' . $config['select'] . ' FROM ' . $table . ' ORDER BY ' . $pk . ' ASC');
        respond($stmt->fetchAll());
    }

    if ($table === 'users') {
        // The browser only edits the signed-in staff member's profile. Account creation is CLI-only.
        if ($method !== 'PATCH' || (string)($_GET['id'] ?? '') !== (string)$user['user_id']) {
            fail('Staff accounts can only edit their own profile.', 403);
        }
    }

    if ($method === 'POST') {
        if ($table === 'users') fail('Create staff accounts using the one-time admin setup command.', 403);
        $input = body();
        $data = [];
        foreach ($config['columns'] as $column) {
            if (array_key_exists($column, $input)) $data[$column] = $input[$column];
        }

        // students.student_id is not auto-generated, so keep the one sent by the page
        if ($table === 'students' && !empty($input['student_id'])) {
            $data['student_id'] = $input['student_id'];
        }

        // Null identity keys from the frontend are intentionally omitted; PostgreSQL generates them.
        if (!$data) fail('No valid fields were provided.', 422);
        foreach (['is_active', 'enrollment_open'] as $booleanColumn) {
            if (array_key_exists($booleanColumn, $data)) $data[$booleanColumn] = filter_var($data[$booleanColumn], FILTER_VALIDATE_BOOLEAN) ? 'true' : 'false';
        }
        $cols = array_keys($data);
        $quoted = implode(', ', $cols);
        $holders = implode(', ', array_map(fn($c) => ':' . $c, $cols));
        $sql = 'INSERT INTO ' . $table . ' (' . $quoted . ') VALUES (' . $holders . ') RETURNING ' . $pk;
        $stmt = db()->prepare($sql);
        $stmt->execute($data);
        respond(['ok' => true, $pk => $stmt->fetchColumn()], 201);
    }

    if ($method === 'PATCH') {
        $id = $_GET['id'] ?? '';
        if ($id === '') fail('Record ID is required.', 422);
        $input = body();
        $data = [];
        foreach ($config['columns'] as $column) {
            if (array_key_exists($column, $input)) $data[$column] = $input[$column];
        }
        if (!$data) fail('No valid fields were provided.', 422);
        foreach (['is_active', 'enrollment_open'] as $booleanColumn) {
            if (array_key_exists($booleanColumn, $data)) $data[$booleanColumn] = filter_var($data[$booleanColumn], FILTER_VALIDATE_BOOLEAN) ? 'true' : 'false';
        }
        $sets = [];
        foreach (array_keys($data) as $column) $sets[] = $column . ' = :' . $column;
        $data['_id'] = $id;
        $stmt = db()->prepare('UPDATE ' . $table . ' SET ' . implode(', ', $sets) . ' WHERE ' . $pk . ' = :_id');
        $stmt->execute($data);
        if ($stmt->rowCount() === 0) {
            $check = db()->prepare('SELECT 1 FROM ' . $table . ' WHERE ' . $pk . ' = :id');
            $check->execute(['id' => $id]);
            if (!$check->fetchColumn()) fail('Record not found.', 404);
        }
        respond(['ok' => true]);
    }

    if ($method === 'DELETE') {
        if ($table === 'users') fail('Staff accounts cannot be deleted from this screen.', 403);
        $id = $_GET['id'] ?? '';
        if ($id === '') fail('Record ID is required.', 422);
        $stmt = db()->prepare('DELETE FROM ' . $table . ' WHERE ' . $pk . ' = :id');
        $stmt->execute(['id' => $id]);
        if ($stmt->rowCount() === 0) fail('Record not found.', 404);
        respond(['ok' => true]);
    }

    fail('Method not allowed.', 405);
} catch (PDOException $e) {
    error_log('Trinify database error: ' . $e->getMessage());
    $message = 'The database could not complete that request. Check required fields, duplicate records, and related records.';
    if (str_contains($e->getMessage(), 'SQLSTATE[08006]') || str_contains($e->getMessage(), 'SQLSTATE[08001]')) {
        $message = 'Database connection failed. Check DATABASE_URL in Render.';
    }
    fail($message, 400);
} catch (Throwable $e) {
    error_log('Trinify API error: ' . $e->getMessage());
    fail('An unexpected server error occurred. Check the Render logs.', 500);
}
