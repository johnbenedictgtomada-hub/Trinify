<?php
declare(strict_types=1);

// Run once from the Render Shell after setting ADMIN_USERNAME, ADMIN_EMAIL,
// ADMIN_PASSWORD and DATABASE_URL as environment variables.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit("Not found\n");
}
$url = getenv('DATABASE_URL');
$username = trim((string)getenv('ADMIN_USERNAME'));
$email = strtolower(trim((string)getenv('ADMIN_EMAIL')));
$password = (string)getenv('ADMIN_PASSWORD');
if (!$url || !$username || !$email || strlen($password) < 8) {
    fwrite(STDERR, "Set DATABASE_URL, ADMIN_USERNAME, ADMIN_EMAIL and ADMIN_PASSWORD. Password must be at least 8 characters.\n");
    exit(1);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !preg_match('/^[^\s@]+@tua\.edu\.ph$/i', $email)) {
    fwrite(STDERR, "ADMIN_EMAIL must be a valid @tua.edu.ph address because the Trinify login screen requires it.\n");
    exit(1);
}
$p = parse_url($url);
if (!$p || empty($p['host']) || empty($p['user']) || !array_key_exists('pass', $p)) {
    fwrite(STDERR, "DATABASE_URL is invalid.\n");
    exit(1);
}
$dsn = sprintf('pgsql:host=%s;port=%d;dbname=%s;sslmode=require', $p['host'], $p['port'] ?? 5432, ltrim($p['path'] ?? '/postgres', '/'));
try {
    $pdo = new PDO($dsn, rawurldecode($p['user']), rawurldecode($p['pass']), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $role = $pdo->query("SELECT role_id FROM roles WHERE role_name = 'Admin' LIMIT 1")->fetchColumn();
    if (!$role) throw new RuntimeException("The Admin role is missing. Confirm the Supabase schema was imported.");
    $check = $pdo->prepare('SELECT user_id FROM users WHERE lower(email) = :email OR username = :username');
    $check->execute(['email' => $email, 'username' => $username]);
    if ($check->fetchColumn()) throw new RuntimeException("That admin email or username already exists. No account was changed.");
    $stmt = $pdo->prepare('INSERT INTO users (role_id, username, password_hash, email, is_active) VALUES (:role, :username, :hash, :email, TRUE) RETURNING user_id');
    $stmt->execute(['role' => $role, 'username' => $username, 'hash' => password_hash($password, PASSWORD_DEFAULT), 'email' => $email]);
    echo 'Admin account created successfully. User ID: ' . $stmt->fetchColumn() . PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Admin setup failed: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
