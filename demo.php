<?php
header("Content-Type: application/json; charset=utf-8");
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: GET,POST");
header("Access-Control-Allow-Headers: Content-Type");

$apiStage = "設定ファイル読み込み";
set_exception_handler(function (Throwable $error) use (&$apiStage): void {
    error_log("demo.php {$apiStage} failed: " . $error->getMessage());
    http_response_code(500);
    if (!headers_sent()) {
        header("Content-Type: application/json; charset=utf-8");
    }
    echo json_encode(["error" => "API処理に失敗しました。"], JSON_INVALID_UTF8_SUBSTITUTE);
});

// 秘密ファイルへのアクセスを許可するフラグ
define('ALLOW_ACCESS', true);

// 【変更点】同じ階層（./）のファイルを読み込む
require_once __DIR__ . '/secure_config.php';
require_once __DIR__ . '/employ_password.php';

$apiStage = "データベース接続";
$host = defined('HOSTNAME') ? HOSTNAME : false;
$dbname = defined('DBNAME') ? DBNAME : false;
$user = defined('DBUSER') ? DBUSER : false;
$pass = defined('DBPASS') ? DBPASS : false;
$VALID_KEY = defined('VALID_KEY') ? VALID_KEY : false;


if (!isset($_POST["db_ApiKey"]) ) {
    echo json_encode(["error" => "api key is not set"]);
    exit;
}

if (!isset($_POST["db_ApiKey"]) || $_POST["db_ApiKey"] !== $VALID_KEY) {
    echo json_encode(["error" => "invalid api key"]);
    exit;
}

//Lineからのみアクセス可とする。（本番用）
//if (strpos($_SERVER['HTTP_USER_AGENT'], 'Line') === false) {
//    exit(json_encode(["error" => "forbidden"]));
//}

try {
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $user, $pass);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
} catch (Exception $e) {
    error_log("demo.php database connection failed: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(["error" => "データベースに接続できませんでした。"]);
    exit;
}

$apiStage = "APIトークン検証";
$db_token = $_POST["db_token"] ?? "";

$del = time() - 600;

$pdo->prepare("DELETE FROM api_token WHERE created_at < :del")
    ->execute([":del" => $del]);

$stmt = $pdo->prepare("SELECT expire_at FROM api_token WHERE token = :token");
$stmt->execute([":token" => $db_token]);
$row = $stmt->fetch();

if (!$row || time() > $row["expire_at"]) {
    echo json_encode(["error" => "invalid or expired token"]);
    exit;
}

$stmt = $pdo->prepare("SELECT * FROM api_token WHERE token = :token");
$stmt->execute([':token' => $db_token]);
$row = $stmt->fetch();

if (!$row) {
    // token 不一致 → エラー
    echo json_encode(["error" => "invalid token"]);
    exit;
}

// token が一致したので削除（ワンタイム）
$pdo->prepare("DELETE FROM api_token WHERE token = :token")
    ->execute([':token' => $db_token]);

function userHasAuthority(PDO $pdo, string $lineId, array $authorities, ?string $compId = null): bool
{
    if ($lineId === "" || $authorities === []) {
        return false;
    }

    if (in_array(9, $authorities, true)) {
        $systemAdmin = $pdo->prepare("
            SELECT 1
            FROM USER_TBL U
            INNER JOIN STAFF_AUTH_TBL SA ON SA.ID = U.ID
            WHERE U.LINE_ID = :lineId AND SA.AUTH = 9
            LIMIT 1
        ");
        $systemAdmin->execute([":lineId" => $lineId]);
        if ($systemAdmin->fetchColumn()) {
            return true;
        }
    }

    $placeholders = implode(",", array_fill(0, count($authorities), "?"));
    $sql = "
        SELECT 1
        FROM USER_TBL U
        INNER JOIN STAFF_AUTH_TBL SA ON SA.ID = U.ID
        WHERE U.LINE_ID = ? AND SA.AUTH IN ({$placeholders})
    ";
    $params = array_merge([$lineId], $authorities);
    if ($compId !== null) {
        $sql .= " AND SA.COMP_ID = ?";
        $params[] = $compId;
    }
    $sql .= " LIMIT 1";

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return (bool)$stmt->fetchColumn();
}

// マイページの登録情報を検証し、保存する値（整形済み）とエラー文を返す。
// 画面側（index.html の validateMyProfileForm）と同じ規則にそろえる。
function validateMyProfileInput(array $input): array
{
    $text = static function ($value): string {
        if (!is_string($value)) {
            return "";
        }
        // 制御文字を除き、前後の空白を取る。
        return trim(preg_replace('/[\x00-\x1F\x7F]/u', '', $value) ?? "");
    };
    // 氏名の間の全角スペースはそのまま残し、前後の空白（全角を含む）だけを取る。
    $name = preg_replace('/\A\s+|\s+\z/u', '', $text($input["Name"] ?? "")) ?? "";
    $email = mb_convert_kana($text($input["Email"] ?? ""), "a");
    $phone = mb_convert_kana($text($input["Tel"] ?? ""), "a");
    $phone = str_replace(["ー", "－", "―", "‐"], "-", $phone);
    $phoneDigits = preg_replace('/\D/', '', $phone) ?? "";

    $errors = [];
    if ($name === "") {
        $errors[] = "氏名を入力してください。";
    } elseif (mb_strlen($name) > 50) {
        $errors[] = "氏名は50文字以内で入力してください。";
    }
    if ($email !== "" && (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false)) {
        $errors[] = "正しいメールアドレスを入力してください。";
    }
    if ($phone === "") {
        $errors[] = "電話番号を入力してください。";
    } elseif (!preg_match('/\A[0-9-]+\z/', $phone) || !preg_match('/\A0[0-9]{9,10}\z/', $phoneDigits)) {
        $errors[] = "電話番号は0から始まる10桁または11桁で入力してください。";
    }

    return ["name" => $name, "email" => $email, "phone" => $phone, "errors" => $errors];
}

// 新しいパスワードの規則：8〜64文字の半角英数字・記号で、英字と数字を両方含む。
// 画面側（index.html の getPasswordRuleErrors）と同じ規則にそろえる。
function validateNewPassword($password): array
{
    if (!is_string($password) || $password === "") {
        return ["新しいパスワードを入力してください。"];
    }
    $errors = [];
    if (strlen($password) < 8 || strlen($password) > 64) {
        $errors[] = "パスワードは8文字以上64文字以内で入力してください。";
    }
    if (!preg_match('/\A[\x21-\x7E]+\z/', $password)) {
        $errors[] = "パスワードに使えるのは半角の英字・数字・記号だけです（空白は使えません）。";
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) {
        $errors[] = "パスワードには英字と数字を両方含めてください。";
    }
    return $errors;
}

// パスワードリセット用の仮パスワードを作る（12文字。英字と数字を必ず含み、validateNewPasswordを満たす）。
// 口頭やメモで伝えやすいよう、見間違えやすい文字（0/O、1/l/I など）は使わない。
function generateTemporaryPassword(): string
{
    $letters = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
    $digits = "23456789";
    $all = $letters . $digits;
    $characters = [
        $letters[random_int(0, strlen($letters) - 1)],
        $digits[random_int(0, strlen($digits) - 1)]
    ];
    while (count($characters) < 12) {
        $characters[] = $all[random_int(0, strlen($all) - 1)];
    }
    // 先頭2文字の種類が固定にならないよう、安全な乱数で並べ替える。
    for ($i = count($characters) - 1; $i > 0; $i--) {
        $j = random_int(0, $i);
        [$characters[$i], $characters[$j]] = [$characters[$j], $characters[$i]];
    }
    return implode("", $characters);
}

// 募集内容（修正時）を検証し、保存する値とエラー文を返す。
// 画面側（index.html の validateRecruitmentForm）と同じ規則にそろえる。
function validateRecruitmentInput(array $input): array
{
    $text = static function ($value): string {
        if (!is_string($value)) {
            return "";
        }
        return trim(preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $value) ?? "");
    };
    $managerName = $text($input["recruitmentManagerName"] ?? "");
    $userName = $text($input["recruitmentName"] ?? "");
    $careLevel = $text($input["recruitmentCareLevel"] ?? "");
    $gender = $text($input["recruitmentGender"] ?? "");
    $age = mb_convert_kana($text($input["recruitmentAge"] ?? ""), "n");
    $startDate = $text($input["recruitmentStartDateTime"] ?? "");
    $freeText = $text($input["recruitmentFreeText"] ?? "");
    $comment = $text($input["recruitmentResultOutput"] ?? "");

    $errors = [];
    if ($managerName === "") {
        $errors[] = "担当者名を入力してください。";
    } elseif (mb_strlen($managerName) > 50) {
        $errors[] = "担当者名は50文字以内で入力してください。";
    }
    if (mb_strlen($userName) > 20) {
        $errors[] = "利用者様のイニシャルは20文字以内で入力してください。";
    }
    if (!in_array($careLevel, ["0", "1", "2", "11", "12", "13", "14", "15"], true)) {
        $errors[] = "利用者様の要介護度を選択してください。";
    }
    if (!in_array($gender, ["0", "1", "2"], true)) {
        $errors[] = "性別を選択してください。";
    }
    if (!preg_match('/\A[0-9]{1,3}\z/', $age) || (int)$age > 130) {
        $errors[] = "年齢は0〜130の数字で入力してください。";
    }
    if ($startDate !== "") {
        $date = DateTime::createFromFormat("!Y-m-d", $startDate);
        if (!$date || $date->format("Y-m-d") !== $startDate) {
            $errors[] = "利用予定開始日の日付が正しくありません。";
        }
    }
    if (mb_strlen($freeText) > 1000) {
        $errors[] = "フリー入力欄は1000文字以内で入力してください。";
    }
    if (mb_strlen($comment) > 1000) {
        $errors[] = "紹介文は1000文字以内で入力してください。";
    }

    return [
        "managerName" => $managerName,
        "userName" => $userName === "" ? "(仮)Y.T" : $userName,
        "careLevel" => (int)$careLevel,
        "gender" => $gender,
        "age" => (int)$age,
        "startDate" => $startDate === "" ? null : $startDate,
        "freeText" => $freeText,
        "comment" => $comment,
        "errors" => $errors
    ];
}

function denyUnauthorizedAction(string $message = "この操作を行う権限がありません。"): void
{
    http_response_code(403);
    echo json_encode(["error" => $message]);
}

// ----------------------
// LINEユーザーの本人確認（LIFFのIDトークン検証）
// ----------------------
// 画面からは liff.getIDToken() のトークンだけを受け取り、LINEのAPIで検証してユーザーID（sub）を取り出す。
// 画面から送られたLINE IDは改ざんできるため使わない。取り出したIDは getProfile() の userId と同じ値。

// LIFFアプリを追加しているLINEログインチャネルのチャネルID。
if (!defined('LINE_LOGIN_CHANNEL_ID')) {
    define('LINE_LOGIN_CHANNEL_ID', '2009866730');
}

// IDトークンを検証し、成功したらLINEユーザーIDを返す。
// 失敗したら null を返し、$errorCode に "expired"（有効期限切れ）/ "unavailable"（LINEに接続できない）/ "invalid" を入れる。
function verifyLiffIdToken($idToken, ?string &$errorCode = null): ?string
{
    $errorCode = null;
    if (!is_string($idToken) || $idToken === '' || strlen($idToken) > 4096) {
        $errorCode = 'invalid';
        return null;
    }
    if (!function_exists('curl_init')) {
        throw new RuntimeException('cURL extension is required to verify the LINE ID token.');
    }

    $request = curl_init('https://api.line.me/oauth2/v2.1/verify');
    curl_setopt_array($request, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query([
            'id_token' => $idToken,
            'client_id' => LINE_LOGIN_CHANNEL_ID
        ]),
        CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 10
    ]);
    $response = curl_exec($request);
    $status = curl_getinfo($request, CURLINFO_HTTP_CODE);
    if ($response === false || $status >= 500) {
        error_log('LINE ID token verification unavailable: ' . ($response === false ? curl_error($request) : "HTTP {$status}"));
        $errorCode = 'unavailable';
        return null;
    }

    $body = json_decode($response, true);
    if (
        $status === 200
        && is_array($body)
        && isset($body['sub'])
        && is_string($body['sub'])
        && $body['sub'] !== ''
        && (string)($body['aud'] ?? '') === (string)LINE_LOGIN_CHANNEL_ID
    ) {
        return $body['sub'];
    }

    $description = is_array($body) ? (string)($body['error_description'] ?? '') : '';
    $errorCode = stripos($description, 'expired') !== false ? 'expired' : 'invalid';
    return null;
}

// 本人確認に失敗したときの応答。画面側は code を見て再読み込みを案内する。
function respondLineAuthError(?string $errorCode): void
{
    if ($errorCode === 'unavailable') {
        http_response_code(503);
        echo json_encode([
            'error' => 'LINEの本人確認に接続できませんでした。時間をおいて再度お試しください。',
            'code' => 'LINE_AUTH_UNAVAILABLE'
        ]);
        return;
    }
    http_response_code(401);
    if ($errorCode === 'expired') {
        echo json_encode([
            'error' => 'ログインの有効期限が切れました。再読み込みしてください。',
            'code' => 'LINE_ID_TOKEN_EXPIRED'
        ]);
        return;
    }
    echo json_encode([
        'error' => 'LINEユーザーを確認できませんでした。',
        'code' => 'LINE_AUTH_FAILED'
    ]);
}

// POST データ取得
$action = $_POST["action"] ?? "";
// 現在の時刻取得
$now = date("Y-m-d H:i:s");

$lineBoundActions = [
    "getUserData",
    "registerUser",
    "Bosyuu",
    "BosyuuIchiranHyouzi",
    "MyOuboRecruitmentList",
    "BosyuuSyousaiHyouzi",
    "Oubo",
    "OuboIchiranHyouzi",
    "OuboSyousaiHyouzi",
    "changeFlag",
    "REQ_CANCEL",
    "RES_CANCEL",
    "getOfficeUsers",
    "updateUserAuth",
    "removeOfficeUser",
    "getOfficeInfo",
    "updateOfficeInfo",
    "updateMyProfile",
    "changeMyPassword",
    "resetUserPassword",
    "BosyuuSyuusei"
];
if (in_array($action, $lineBoundActions, true)) {
    $lineAuthError = null;
    $verifiedLineId = verifyLiffIdToken($_POST["LiffIdToken"] ?? "", $lineAuthError);
    if ($verifiedLineId === null) {
        respondLineAuthError($lineAuthError);
        exit;
    }
    // 以降の処理は $_POST["LineID"] を参照するため、画面から送られた値ではなく検証済みのIDで置き換える。
    $_POST["LineID"] = $verifiedLineId;
}

switch ($action) {

    //-------------------------
    // 登録フォーム用の事業所一覧
    //-------------------------
    case "getOfficeList":
        $stmt = $pdo->query("
            SELECT COMP_ID, COMP_NAME
            FROM SISETU_TBL
            ORDER BY COMP_NAME, COMP_ID
        ");
        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC), JSON_INVALID_UTF8_SUBSTITUTE);
        break;

    //-------------------------
    // ユーザー情報の取得
    //-------------------------
    case "getUserData":
        $stmt = $pdo->prepare("
            SELECT
                U.LINE_ID,
                U.PHONE AS USER_PHONE,
                U.MAIL AS USER_MAIL,
                U.NAME,
                SA.AUTH,
                SA.SUM_SCORE,
                SA.KAISUU,
                SA.CANCEL,
                SISETU.*
            FROM USER_TBL U
            INNER JOIN STAFF_AUTH_TBL SA
                ON U.ID = SA.ID
            LEFT JOIN SISETU_TBL SISETU
                ON SA.COMP_ID = SISETU.COMP_ID
            WHERE U.LINE_ID = :LineID
            ORDER BY SA.AUTH DESC, SA.COMP_ID
        ");

        $stmt->execute([
	        ":LineID" => $_POST["LineID"]
	    ]);
        
        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
        break;

    // -------------------------
    // ユーザ情報の登録
    // -------------------------
    case "registerUser":
        $apiStage = "ユーザー登録入力検証";
        // 所属事業所と権限は招待トークン（QR_TOKEN_TBL）に保存された値だけを使う。
        // 本人から送られた事業所・権限の値は受け取らない。
        $inviteToken = $_POST["InviteToken"] ?? "";
        if (!is_string($inviteToken) || !preg_match('/\A[a-f0-9]{64}\z/', $inviteToken)) {
            http_response_code(403);
            echo json_encode(["error" => "招待リンクが無効または期限切れです。"]);
            break;
        }

        // 登録済みユーザーの所属追加（兼務）では、氏名・パスワードなどは受け取らない。
        $password = $_POST["Password"] ?? "";
        $passwordHash = null;
        // 新規登録のパスワードもマイページの変更と同じ規則で確認する。
        if (is_string($password) && $password !== "") {
            $passwordErrors = validateNewPassword($password);
            if ($passwordErrors !== []) {
                http_response_code(400);
                echo json_encode(["error" => implode("\n", $passwordErrors)]);
                break;
            }
        }
        try {
            if (is_string($password) && $password !== "") {
                $passwordHash = hashEmployPassword($password);
            }
        } catch (InvalidArgumentException $error) {
            http_response_code(400);
            echo json_encode(["error" => $error->getMessage()]);
            break;
        } catch (RuntimeException $error) {
            error_log("demo.php password hashing failed: " . $error->getMessage());
            http_response_code(500);
            echo json_encode(["error" => "パスワードを処理できませんでした。"]);
            break;
        }

        $apiStage = "ユーザーID採番ロック取得";
        $idLockName = "USER_TBL_ID_SEQUENCE";
        $lockStatement = $pdo->prepare("SELECT GET_LOCK(:lockName, 10)");
        $lockStatement->execute([":lockName" => $idLockName]);
        if ((int)$lockStatement->fetchColumn() !== 1) {
            throw new RuntimeException("ユーザーID採番ロックを取得できませんでした。");
        }

        try {
            $pdo->beginTransaction();
            $apiStage = "招待トークンと事業所の検証・ユーザーDB登録";

            $lineId = $_POST["LineID"] ?? "";
            if (!is_string($lineId) || trim($lineId) === "") {
                $pdo->rollBack();
                http_response_code(400);
                echo json_encode(["error" => "LINEユーザーIDがありません。"]);
                break;
            }

            $existingUserStatement = $pdo->prepare("
                SELECT ID
                FROM USER_TBL
                WHERE LINE_ID = :lineId
                LIMIT 1
                FOR UPDATE
            ");
            $existingUserStatement->execute([":lineId" => $lineId]);
            // 登録済みなら、ユーザー情報は変えずに招待先の所属だけを追加する（兼務）。
            $existingUserId = $existingUserStatement->fetchColumn();
            if ($existingUserId === false && $passwordHash === null) {
                $pdo->rollBack();
                http_response_code(400);
                echo json_encode(["error" => "パスワードを入力してください。"]);
                break;
            }

            // 新規登録ではメールアドレスを必須にする（所属追加では受け取らない）。
            $registrationEmail = "";
            if ($existingUserId === false) {
                $rawEmail = $_POST["Email"] ?? "";
                $registrationEmail = trim(mb_convert_kana(is_string($rawEmail) ? $rawEmail : "", "a"));
                $emailError = null;
                if ($registrationEmail === "") {
                    $emailError = "メールアドレスを入力してください。";
                } elseif (strlen($registrationEmail) > 254 || filter_var($registrationEmail, FILTER_VALIDATE_EMAIL) === false) {
                    $emailError = "正しいメールアドレスを入力してください。";
                }
                if ($emailError !== null) {
                    $pdo->rollBack();
                    http_response_code(400);
                    echo json_encode(["error" => $emailError]);
                    break;
                }
            }

            $stmt = $pdo->prepare("
                SELECT EXPIRES_AT, USED, COMP_ID, AUTH
                FROM QR_TOKEN_TBL
                WHERE TOKEN = :token
                FOR UPDATE
            ");
            $stmt->execute([":token" => $inviteToken]);
            $invite = $stmt->fetch(PDO::FETCH_ASSOC);
            if (
                !$invite
                || (int)$invite["USED"] !== 0
                || strtotime($invite["EXPIRES_AT"] . " UTC") <= time()
                || $invite["COMP_ID"] === null
                || trim((string)$invite["COMP_ID"]) === ""
                || $invite["AUTH"] === null
                || !in_array((int)$invite["AUTH"], [0, 2, 5], true)
            ) {
                $pdo->rollBack();
                http_response_code(403);
                echo json_encode(["error" => "招待リンクが無効または期限切れです。"]);
                break;
            }

            $inviteCompId = (string)$invite["COMP_ID"];
            $inviteAuth = (int)$invite["AUTH"];

            // 招待先の事業所が今も存在するか確認する。
            $officeStatement = $pdo->prepare("
                SELECT 1
                FROM SISETU_TBL
                WHERE COMP_ID = :COMP_ID
                LIMIT 1
            ");
            $officeStatement->execute([":COMP_ID" => $inviteCompId]);
            if (!$officeStatement->fetchColumn()) {
                $pdo->rollBack();
                http_response_code(400);
                echo json_encode(["error" => "招待先の事業所が見つかりません。"]);
                break;
            }

            // 同じ事業所への二重登録は招待を消費せずに拒否する（権限の変更は管理画面で行う）。
            if ($existingUserId !== false) {
                $membershipStatement = $pdo->prepare("
                    SELECT 1
                    FROM STAFF_AUTH_TBL
                    WHERE ID = :ID AND COMP_ID = :COMP_ID
                    LIMIT 1
                    FOR UPDATE
                ");
                $membershipStatement->execute([
                    ":ID" => (string)$existingUserId,
                    ":COMP_ID" => $inviteCompId
                ]);
                if ($membershipStatement->fetchColumn() !== false) {
                    $pdo->rollBack();
                    http_response_code(409);
                    echo json_encode(["error" => "この事業所にはすでに登録されています。"]);
                    break;
                }
            }

            $stmt = $pdo->prepare("
                UPDATE QR_TOKEN_TBL
                SET USED = 1, USED_AT = UTC_TIMESTAMP()
                WHERE TOKEN = :token AND USED = 0
            ");
            $stmt->execute([":token" => $inviteToken]);
            if ($stmt->rowCount() !== 1) {
                $pdo->rollBack();
                http_response_code(403);
                echo json_encode(["error" => "招待リンクが無効または期限切れです。"]);
                break;
            }

            $registeredAt = date("Y-m-d H:i:s");
            if ($existingUserId !== false) {
                $userId = (string)$existingUserId;
            } else {
                $nextUserId = (int)$pdo->query("
                    SELECT COALESCE(MAX(CAST(ID AS UNSIGNED)), 0) + 1
                    FROM USER_TBL
                    WHERE ID REGEXP '^[0-9]+$'
                ")->fetchColumn();
                $userId = (string)$nextUserId;

                $stmt = $pdo->prepare("
                    INSERT INTO USER_TBL (
                        ID, LINE_ID, PHONE, MAIL, NAME, PASSWORD,
                        CREATE_AT, CREATE_BY, UPDATE_AT, UPDATE_BY
                    ) VALUES (
                        :ID, :LINE_ID, :PHONE, :MAIL, :NAME, :PASSWORD,
                        :CREATE_AT, :CREATE_BY, :UPDATE_AT, :UPDATE_BY
                    )
                ");
                $stmt->execute([
                    ":ID" => $userId,
                    ":LINE_ID" => $lineId,
                    ":PHONE" => $_POST["Tel"] ?? "",
                    ":MAIL" => $registrationEmail,
                    ":NAME" => $_POST["Name"] ?? "",
                    ":PASSWORD" => $passwordHash,
                    ":CREATE_AT" => $registeredAt,
                    ":CREATE_BY" => $lineId,
                    ":UPDATE_AT" => $registeredAt,
                    ":UPDATE_BY" => $lineId
                ]);
            }

            $stmt = $pdo->prepare("
                INSERT INTO STAFF_AUTH_TBL (
                    ID, COMP_ID, AUTH, SUM_SCORE, KAISUU, CANCEL,
                    CREATE_AT, CREATE_BY, UPDATE_AT, UPDATE_BY
                ) VALUES (
                    :ID, :COMP_ID, :AUTH, 0, 0, 0,
                    :CREATE_AT, :CREATE_BY, :UPDATE_AT, :UPDATE_BY
                )
            ");
            $stmt->execute([
                ":ID" => $userId,
                ":COMP_ID" => $inviteCompId,
                ":AUTH" => $inviteAuth,
                ":CREATE_AT" => $registeredAt,
                ":CREATE_BY" => $lineId,
                ":UPDATE_AT" => $registeredAt,
                ":UPDATE_BY" => $lineId
            ]);
            $pdo->commit();
            echo json_encode([
                "status" => "registerUser",
                "officeAdded" => $existingUserId !== false
            ]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        } finally {
            $releaseLock = $pdo->prepare("SELECT RELEASE_LOCK(:lockName)");
            $releaseLock->execute([":lockName" => $idLockName]);
        }
        break;

    // -------------------------
    // 募集情報の登録
    // -------------------------
    case "Bosyuu":
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["recruitmentCompId"] ?? "";
        if (
            !is_string($lineId)
            || !is_string($compId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9], $compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        $officeStatement = $pdo->prepare("
            SELECT COMP_NAME
            FROM SISETU_TBL
            WHERE COMP_ID = :COMP_ID
            LIMIT 1
        ");
        $officeStatement->execute([":COMP_ID" => $compId]);
        $registeredOfficeName = $officeStatement->fetchColumn();
        if ($registeredOfficeName === false) {
            http_response_code(400);
            echo json_encode(["error" => "事業所が見つかりません。"]);
            break;
        }

        $stmt = $pdo->query("SELECT COALESCE(MAX(REQ_ID), 0) + 1 AS next_id FROM REQ_TBL");
        $nextId = $stmt->fetchColumn();
        $recruitmentName = trim($_POST["recruitmentName"] ?? '') ?: '(仮)Y.T';

        $stmt = $pdo->prepare("
            INSERT INTO `REQ_TBL` (
                `REQ_ID`,
                `COMP_ID`,
                `COMP_NAME`,
                `NAME`,
                `START`,
                `USER_NAME`,
                `AGE`,
                `SEX`,
                `CARE_LEVEL`,
                `REMARK`,
                `COMMENT`,
                `CREATE_AT`,
                `CREATE_BY`,
                `UPDATE_AT`,
                `UPDATE_BY`
            ) VALUES (
                :REQ_ID,
                :COMP_ID,
                :COMP_NAME,
                :NAME,
                :START,
                :USER_NAME,
                :AGE,
                :SEX,
                :CARE_LEVEL,
                :REMARK,
                :COMMENT,
                :CREATE_AT,
                :CREATE_BY,
                :UPDATE_AT,
                :UPDATE_BY
            )
        ");
        $stmt->execute([
            ":REQ_ID" => $nextId,
            ":COMP_ID" => $compId,
            ":COMP_NAME" => $registeredOfficeName,
            ":NAME" => $_POST["recruitmentManagerName"] ?? '',
            ":START" => $_POST["recruitmentStartDateTime"] ?? null,
            ":USER_NAME" => $recruitmentName,
            ":AGE" => $_POST["recruitmentAge"] ?? 0,
            ":SEX" => $_POST["recruitmentGender"] ?? '',
            ":CARE_LEVEL" => $_POST["recruitmentCareLevel"] ?? 0,
            ":REMARK" => $_POST["recruitmentFreeText"] ?? '',
            ":COMMENT" => $_POST["recruitmentResultOutput"] ?? '',
            ":CREATE_AT" => $now,
            ":CREATE_BY" => $_POST["LineID"] ?? '',
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $_POST["LineID"] ?? ''
        ]);
        echo json_encode([
            "status" => "Bosyuu",
            "REQ_ID" => $nextId
        ]);
        break;

    //-------------------------
    // 募集情報の取得(募集情報一覧表示)
    //-------------------------
    case "BosyuuIchiranHyouzi":
        $lineId = $_POST["LineID"] ?? "";
        if (
            !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [0, 2, 5, 9])
        ) {
            denyUnauthorizedAction();
            break;
        }

        if (($_POST["includeEnded"] ?? "0") === "1") {
            $stmt = $pdo->prepare("
                SELECT REQ.*
                FROM REQ_TBL REQ
                WHERE (REQ.FLAG = 0 AND REQ.DELETE_FLAG = 0)
                    OR EXISTS (
                        SELECT 1
                        FROM USER_TBL VIEWER
                        INNER JOIN STAFF_AUTH_TBL VIEWER_AUTH
                            ON VIEWER_AUTH.ID = VIEWER.ID
                        WHERE VIEWER.LINE_ID = :LineID
                            AND (
                                VIEWER_AUTH.AUTH = 9
                                OR (
                                    VIEWER_AUTH.AUTH IN (2, 5)
                                    AND VIEWER_AUTH.COMP_ID = REQ.COMP_ID
                                )
                            )
                    )
            ");
            $stmt->execute([":LineID" => $lineId]);
        } else {
            $stmt = $pdo->query("SELECT * FROM REQ_TBL WHERE FLAG = 0 AND DELETE_FLAG = 0");
        }
        
        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
        break;

    //-------------------------
    // 応募者本人の応募履歴を募集情報として取得
    //-------------------------
    case "MyOuboRecruitmentList":
        $lineId = $_POST["LineID"] ?? "";
        if (
            !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [0, 2, 5, 9])
        ) {
            denyUnauthorizedAction();
            break;
        }

        $stmt = $pdo->prepare("
            SELECT
                REQ.*,
                APPLICATION.RES_ID,
                APPLICATION.CREATE_BY AS OUBOSYA_LINE_ID,
                APPLICATION.RES_COMP_ID
            FROM REQ_TBL REQ
            INNER JOIN (
                -- 兼務者は事業所ごとに応募できるため、応募元の事業所ごとに1件返す。
                SELECT REQ_ID, COMP_ID AS RES_COMP_ID, MIN(RES_ID) AS RES_ID, CREATE_BY
                FROM RES_TBL
                WHERE CREATE_BY = :LineID AND DELETE_FLAG = 0
                GROUP BY REQ_ID, COMP_ID, CREATE_BY
            ) APPLICATION ON APPLICATION.REQ_ID = REQ.REQ_ID
        ");
        $stmt->execute([
            ":LineID" => $lineId
        ]);

        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
        break;

    //-------------------------
    // 募集情報の取得(LINEの応募リンククリック時)
    //-------------------------
    case "BosyuuSyousaiHyouzi":
        $lineId = $_POST["LineID"] ?? "";
        if (
            !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [0, 2, 5, 9])
        ) {
            denyUnauthorizedAction();
            break;
        }

        $stmt = $pdo->prepare("
            SELECT * 
            FROM REQ_TBL 
            WHERE REQ_ID = :REQ_ID
        ");
        $stmt->execute([
            ":REQ_ID" => $_POST["recruitmentID"]
        ]);
        $recruitments = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if ($recruitments) {
            $recruitment = $recruitments[0];
            $isPublicRecruitment = isset($recruitment["FLAG"], $recruitment["DELETE_FLAG"])
                && (int)$recruitment["FLAG"] === 0
                && (int)$recruitment["DELETE_FLAG"] === 0;
            if (
                !$isPublicRecruitment
                && (!is_string($lineId)
                    || !userHasAuthority($pdo, $lineId, [2, 5, 9], (string)$recruitment["COMP_ID"]))
            ) {
                denyUnauthorizedAction();
                break;
            }
        }

        echo json_encode($recruitments);
        break;

    //-------------------------
    // 応募情報の登録
    //-------------------------
    case "Oubo":
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["applyOfficeNumber"] ?? "";
        if (
            !is_string($lineId)
            || !is_string($compId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9], $compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        // 重複確認から登録までを1件ずつ処理し、連打や同時送信でも二重に登録されないようにする。
        // 応募IDの採番も同じロックの中で行う。
        $apiStage = "応募登録ロック取得";
        $applyLockName = "RES_TBL_ID_SEQUENCE";
        $lockStatement = $pdo->prepare("SELECT GET_LOCK(:lockName, 10)");
        $lockStatement->execute([":lockName" => $applyLockName]);
        if ((int)$lockStatement->fetchColumn() !== 1) {
            throw new RuntimeException("応募登録ロックを取得できませんでした。");
        }

        try {
            $apiStage = "応募の重複確認・登録";

            // 同じ人が同じ事業所として応募済みなら登録しない。キャンセルした応募は対象外で、再応募できる。
            $stmt = $pdo->prepare("
                SELECT COUNT(*)
                FROM RES_TBL
                WHERE REQ_ID = :REQ_ID
                    AND COMP_ID = :COMP_ID
                    AND CREATE_BY = :LINE_ID
                    AND DELETE_FLAG = 0
            ");
            $stmt->execute([
                ":REQ_ID" => $_POST["recruitmentID"] ?? "",
                ":COMP_ID" => $compId,
                ":LINE_ID" => $lineId
            ]);
            if ((int)$stmt->fetchColumn() > 0) {
                http_response_code(409);
                echo json_encode([
                    "status" => "alreadyApplied",
                    "error" => "この募集にはすでに応募しています。"
                ]);
                break;
            }

            // 応募ID割り振りのための処理
            $stmt = $pdo->query("SELECT COALESCE(MAX(RES_ID), 0) + 1 AS next_id FROM RES_TBL");
            $nextId = $stmt->fetchColumn();

            $stmt = $pdo->prepare("
                INSERT INTO `RES_TBL` (
                    `RES_ID`,
                    `REQ_ID`,
                    `COMP_ID`,
                    `NAME`,
                    `CREATE_AT`,
                    `CREATE_BY`,
                    `UPDATE_AT`,
                    `UPDATE_BY`
                )VALUES (
                    :RES_ID,
                    :REQ_ID,
                    :COMP_ID,
                    :NAME,
                    :CREATE_AT,
                    :CREATE_BY,
                    :UPDATE_AT,
                    :UPDATE_BY
                )
            ");
            $stmt->execute([
                ":RES_ID" => $nextId,
                ":REQ_ID" => $_POST["recruitmentID"],
                ":COMP_ID" => $_POST["applyOfficeNumber"],
                ":NAME" => $_POST['ManagerName'],
                ":CREATE_AT" => $now,
                ":CREATE_BY" => $_POST["LineID"],
                ":UPDATE_AT" => $now,
                ":UPDATE_BY" => $_POST["LineID"]
            ]);
            echo json_encode([
                "status" => "Oubo",
                "RES_ID" => $nextId
            ]);
        } finally {
            $releaseLock = $pdo->prepare("SELECT RELEASE_LOCK(:lockName)");
            $releaseLock->execute([":lockName" => $applyLockName]);
        }
        break;

    //-------------------------
    // 応募情報の取得(応募情報一覧表示)
    //-------------------------
    case "OuboIchiranHyouzi":
        $lineId = $_POST["LineID"] ?? "";
        if (
            !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9])
        ) {
            denyUnauthorizedAction();
            break;
        }

        $showMatched = !empty($_POST["showMatched"]) && $_POST["showMatched"] === "1";
        $recruitmentAccessCondition = "
            EXISTS (
                SELECT 1
                FROM USER_TBL VIEWER
                INNER JOIN STAFF_AUTH_TBL VIEWER_AUTH
                    ON VIEWER_AUTH.ID = VIEWER.ID
                WHERE VIEWER.LINE_ID = :ViewerLineID
                    AND (
                        VIEWER_AUTH.AUTH = 9
                        OR (
                            VIEWER_AUTH.AUTH IN (2, 5)
                            AND VIEWER_AUTH.COMP_ID = REQ.COMP_ID
                        )
                    )
            )
        ";
        $matchingCondition = $showMatched
            ? "RES.DELETE_FLAG = 0 AND {$recruitmentAccessCondition}"
            : "RES.MATCHING = 0 AND REQ.FLAG = 0 AND RES.DELETE_FLAG = 0 AND {$recruitmentAccessCondition}";

        $stmt = $pdo->prepare("
            SELECT *, 
			REQ.REQ_ID AS REQ_REQ_ID,
            RES.REQ_ID AS RES_REQ_ID, 
            RES.CREATE_BY AS OUBOSYA_LINE_ID, 
            REQ.CREATE_BY AS BOSYUUSYA_LINE_ID,
            REQ.COMP_ID AS REQ_COMP_ID,
            SISETU.COMP_ID AS SISETU_COMP_ID,
            REQ.COMP_NAME AS REQ_COMP_NAME,
            SISETU.COMP_NAME AS SISETU_COMP_NAME,
            REQ.NAME AS REQ_NAME,
            RES.NAME AS RES_NAME,
            REQ.DELETE_FLAG AS REQ_DELETE_FLAG,
            RES.DELETE_FLAG AS RES_DELETE_FLAG,
            RES.MATCHING AS RES_MATCHING
            FROM RES_TBL RES 
            INNER JOIN REQ_TBL REQ 
                ON RES.REQ_ID = REQ.REQ_ID 
            INNER JOIN SISETU_TBL SISETU 
                ON RES.COMP_ID = SISETU.COMP_ID 
            WHERE {$matchingCondition}
        ");
        $stmt->execute([
            ":ViewerLineID" => $lineId
        ]);

        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
        break;

    //-------------------------
    // 応募情報の取得(LINEの応募リンククリック時)
    //-------------------------
    case "OuboSyousaiHyouzi":
        $stmt = $pdo->prepare("
            SELECT *, 
            RES.CREATE_BY AS OUBOSYA_LINE_ID, 
            REQ.CREATE_BY AS BOSYUUSYA_LINE_ID,
            REQ.COMP_ID AS REQ_COMP_ID,
            SISETU.COMP_ID AS SISETU_COMP_ID,
            REQ.COMP_NAME AS REQ_COMP_NAME,
            SISETU.COMP_NAME AS SISETU_COMP_NAME,
            REQ.NAME AS REQ_NAME,
            RES.NAME AS RES_NAME,
            REQ.DELETE_FLAG AS REQ_DELETE_FLAG,
            RES.DELETE_FLAG AS RES_DELETE_FLAG,
            RES.MATCHING AS RES_MATCHING
            FROM RES_TBL RES 
            INNER JOIN REQ_TBL REQ 
                ON RES.REQ_ID = REQ.REQ_ID 
            INNER JOIN SISETU_TBL SISETU 
                ON RES.COMP_ID = SISETU.COMP_ID 
            WHERE RES_ID = :RES_ID
        ");
        $stmt->execute([
            ":RES_ID" => $_POST["ApprovalID"]
        ]);
        $applications = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if (
            $applications
            && !userHasAuthority(
                $pdo,
                (string)($_POST["LineID"] ?? ""),
                [2, 5, 9],
                (string)$applications[0]["REQ_COMP_ID"]
            )
        ) {
            denyUnauthorizedAction();
            break;
        }

        echo json_encode($applications);
        break;

    // -------------------------
    // 承認時、募集・応募テーブルのフラグ更新
    // -------------------------
	case "changeFlag":
        $lineId = $_POST["LineID"] ?? "";
        $stmt = $pdo->prepare("SELECT COMP_ID FROM REQ_TBL WHERE REQ_ID = :REQ_ID");
        $stmt->execute([":REQ_ID" => $_POST["recruitmentID"] ?? ""]);
        $compId = $stmt->fetchColumn();
        if (
            $compId === false
            || !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9], (string)$compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        // 募集テーブルのフラグ更新
	    $stmt = $pdo->prepare("
	        UPDATE REQ_TBL SET 
            FLAG = 1,
            UPDATE_AT = :UPDATE_AT,
            UPDATE_BY = :UPDATE_BY
	        WHERE REQ_ID = :REQ_ID
	    ");
	    $stmt->execute([
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $_POST["LineID"],
	        ":REQ_ID" => $_POST["recruitmentID"]
	    ]);

        // 応募テーブルのフラグ更新
        $stmt = $pdo->prepare(" 
	        UPDATE RES_TBL SET
            MATCHING = 1,
            UPDATE_AT = :UPDATE_AT,
            UPDATE_BY = :UPDATE_BY
	        WHERE REQ_ID = :REQ_ID
	    ");
	    $stmt->execute([
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $_POST["LineID"],
	        ":REQ_ID" => $_POST["recruitmentID"]
	    ]);
	    echo json_encode(["status" => "changeFlag"]);
	    break;

    // -------------------------
    // 募集・応募キャンセル
    // -------------------------
    case "REQ_CANCEL":
        $lineId = $_POST["LineID"] ?? "";
        $stmt = $pdo->prepare("
            SELECT COMP_ID, CREATE_BY
            FROM REQ_TBL
            WHERE REQ_ID = :REQ_ID
        ");
        $stmt->execute([":REQ_ID" => $_POST["recruitmentID"] ?? ""]);
        $recruitment = $stmt->fetch(PDO::FETCH_ASSOC);
        $isSystemAdmin = is_string($lineId)
            && userHasAuthority($pdo, $lineId, [9]);
        if (
            !$recruitment
            || !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9], (string)$recruitment["COMP_ID"])
            || (!$isSystemAdmin && $recruitment["CREATE_BY"] !== $lineId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        // 募集テーブル
        $stmt = $pdo->prepare("
	        UPDATE REQ_TBL 
            SET DELETE_FLAG = 1,
            UPDATE_AT = :UPDATE_AT,
            UPDATE_BY = :UPDATE_BY
	        WHERE REQ_ID = :REQ_ID
	    ");
	    $stmt->execute([
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $_POST["LineID"],
	        ":REQ_ID" => $_POST["recruitmentID"]
	    ]);

        echo json_encode(["status" => "REQ_CANCEL"]);
	    break;

    case "RES_CANCEL":
        $lineId = $_POST["LineID"] ?? "";
        $stmt = $pdo->prepare("
            SELECT COMP_ID
            FROM RES_TBL
            WHERE RES_ID = :RES_ID AND CREATE_BY = :LINE_ID AND DELETE_FLAG = 0
        ");
        $stmt->execute([
            ":RES_ID" => $_POST["OubosyaID"] ?? "",
            ":LINE_ID" => is_string($lineId) ? $lineId : ""
        ]);
        $compId = $stmt->fetchColumn();
        if (
            $compId === false
            || !is_string($lineId)
            || !userHasAuthority($pdo, $lineId, [2, 5, 9], (string)$compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        // 応募テーブル
        $stmt = $pdo->prepare("
	        UPDATE RES_TBL 
            SET DELETE_FLAG = 1,
            UPDATE_AT = :UPDATE_AT,
            UPDATE_BY = :UPDATE_BY
            WHERE RES_ID = :RES_ID
            AND CREATE_BY = :LINE_ID
            AND DELETE_FLAG = 0
	    ");
	    $stmt->execute([
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $_POST["LineID"],
	        ":RES_ID" => $_POST["OubosyaID"],
            ":LINE_ID" => $_POST["LineID"]
	    ]);

	    echo json_encode($stmt->rowCount() > 0
            ? ["status" => "RES_CANCEL"]
            : ["error" => "application not found"]);
	    break;

    // -------------------------
    // 管理画面：事業所に所属するユーザーの一覧
    // 施設管理者（5）は自分が管理者の事業所のみ、システム管理者（9）は全事業所。
    // -------------------------
    case "getOfficeUsers":
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        if (
            !is_string($lineId)
            || !is_string($compId)
            || $compId === ""
            || !userHasAuthority($pdo, $lineId, [5, 9], $compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        // LINE IDは画面に渡さず、ユーザーの指定にはUSER_TBL.IDを使う。
        $stmt = $pdo->prepare("
            SELECT
                U.ID AS USER_ID,
                U.NAME,
                U.PHONE,
                U.MAIL,
                SA.AUTH,
                CASE WHEN U.LINE_ID = :LineID THEN 1 ELSE 0 END AS IS_SELF
            FROM STAFF_AUTH_TBL SA
            INNER JOIN USER_TBL U
                ON U.ID = SA.ID
            WHERE SA.COMP_ID = :COMP_ID
            ORDER BY SA.AUTH DESC, U.NAME, U.ID
        ");
        $stmt->execute([
            ":LineID" => $lineId,
            ":COMP_ID" => $compId
        ]);

        echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC), JSON_INVALID_UTF8_SUBSTITUTE);
        break;

    // -------------------------
    // 管理画面：ユーザーの権限変更
    // 変更するのは指定した事業所での権限だけで、兼務先の権限は変えない。
    // -------------------------
    case "updateUserAuth":
        $apiStage = "ユーザー権限変更";
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        $targetUserId = $_POST["TargetUserId"] ?? "";
        $currentAuth = filter_var($_POST["CurrentAuth"] ?? null, FILTER_VALIDATE_INT);
        $newAuth = filter_var($_POST["NewAuth"] ?? null, FILTER_VALIDATE_INT);
        if (
            !is_string($compId)
            || $compId === ""
            || !is_string($targetUserId)
            || $targetUserId === ""
            || $currentAuth === false
            || !in_array($newAuth, [0, 2, 5], true)
        ) {
            http_response_code(400);
            echo json_encode(["error" => "変更内容が正しくありません。"]);
            break;
        }

        try {
            $pdo->beginTransaction();

            // 操作者本人の権限と、対象ユーザーの権限をロックして確認する。
            // 管理者同士の同時変更でも、権限を失った人の操作が通らないようにするため。
            $stmt = $pdo->prepare("
                SELECT SA.ID, SA.COMP_ID, SA.AUTH, U.LINE_ID
                FROM STAFF_AUTH_TBL SA
                INNER JOIN USER_TBL U
                    ON U.ID = SA.ID
                WHERE U.LINE_ID = :LineID OR SA.COMP_ID = :COMP_ID
                ORDER BY SA.ID, SA.COMP_ID
                FOR UPDATE
            ");
            $stmt->execute([
                ":LineID" => $lineId,
                ":COMP_ID" => $compId
            ]);

            $isManager = false;
            $targetIsSelf = false;
            $targetAuths = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $isSelf = (string)$row["LINE_ID"] === $lineId;
                $isTargetOffice = (string)$row["COMP_ID"] === $compId;
                $auth = (int)$row["AUTH"];
                if ($isSelf && ($auth === 9 || ($auth === 5 && $isTargetOffice))) {
                    $isManager = true;
                }
                if ($isTargetOffice && (string)$row["ID"] === $targetUserId) {
                    $targetAuths[] = $auth;
                    $targetIsSelf = $targetIsSelf || $isSelf;
                }
            }

            if (!$isManager) {
                $pdo->rollBack();
                denyUnauthorizedAction();
                break;
            }
            if ($targetAuths === []) {
                $pdo->rollBack();
                http_response_code(404);
                echo json_encode(["error" => "この事業所に対象のユーザーが見つかりません。"]);
                break;
            }
            // 管理者が誰もいない事業所ができないよう、自分自身の権限は変更させない。
            if ($targetIsSelf) {
                $pdo->rollBack();
                denyUnauthorizedAction("自分自身の権限は変更できません。");
                break;
            }
            if (in_array(9, $targetAuths, true)) {
                $pdo->rollBack();
                denyUnauthorizedAction("システム管理者の権限は変更できません。");
                break;
            }
            if ($targetAuths !== [$currentAuth]) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(["error" => "このユーザーの権限は別の操作で変更されています。一覧を確認してやり直してください。"]);
                break;
            }

            $stmt = $pdo->prepare("
                UPDATE STAFF_AUTH_TBL SET
                AUTH = :AUTH,
                UPDATE_AT = :UPDATE_AT,
                UPDATE_BY = :UPDATE_BY
                WHERE ID = :ID AND COMP_ID = :COMP_ID
            ");
            $stmt->execute([
                ":AUTH" => $newAuth,
                ":UPDATE_AT" => $now,
                ":UPDATE_BY" => $lineId,
                ":ID" => $targetUserId,
                ":COMP_ID" => $compId
            ]);
            $pdo->commit();
            echo json_encode(["status" => "updateUserAuth"]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
        break;

    // -------------------------
    // 管理画面：事業所からユーザーを外す（所属の解除）
    // 消すのは指定した事業所の所属（STAFF_AUTH_TBLの1行）だけで、
    // ユーザー情報・兼務先の所属・過去の募集と応募は残す。
    // -------------------------
    case "removeOfficeUser":
        $apiStage = "所属の解除";
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        $targetUserId = $_POST["TargetUserId"] ?? "";
        $currentAuth = filter_var($_POST["CurrentAuth"] ?? null, FILTER_VALIDATE_INT);
        if (
            !is_string($compId)
            || $compId === ""
            || !is_string($targetUserId)
            || $targetUserId === ""
            || $currentAuth === false
        ) {
            http_response_code(400);
            echo json_encode(["error" => "解除する内容が正しくありません。"]);
            break;
        }

        try {
            $pdo->beginTransaction();

            // 権限変更と同じく、操作者と対象者の所属をロックしてから確認する。
            $stmt = $pdo->prepare("
                SELECT SA.ID, SA.COMP_ID, SA.AUTH, U.LINE_ID
                FROM STAFF_AUTH_TBL SA
                INNER JOIN USER_TBL U
                    ON U.ID = SA.ID
                WHERE U.LINE_ID = :LineID OR SA.COMP_ID = :COMP_ID
                ORDER BY SA.ID, SA.COMP_ID
                FOR UPDATE
            ");
            $stmt->execute([
                ":LineID" => $lineId,
                ":COMP_ID" => $compId
            ]);

            $isManager = false;
            $targetIsSelf = false;
            $targetAuths = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $isSelf = (string)$row["LINE_ID"] === $lineId;
                $isTargetOffice = (string)$row["COMP_ID"] === $compId;
                $auth = (int)$row["AUTH"];
                if ($isSelf && ($auth === 9 || ($auth === 5 && $isTargetOffice))) {
                    $isManager = true;
                }
                if ($isTargetOffice && (string)$row["ID"] === $targetUserId) {
                    $targetAuths[] = $auth;
                    $targetIsSelf = $targetIsSelf || $isSelf;
                }
            }

            if (!$isManager) {
                $pdo->rollBack();
                denyUnauthorizedAction();
                break;
            }
            if ($targetAuths === []) {
                $pdo->rollBack();
                http_response_code(404);
                echo json_encode(["error" => "この事業所に対象のユーザーが見つかりません。すでに解除されている可能性があります。"]);
                break;
            }
            // 管理者が誰もいない事業所ができないよう、自分自身は外せない。
            if ($targetIsSelf) {
                $pdo->rollBack();
                denyUnauthorizedAction("自分自身をこの事業所から外すことはできません。");
                break;
            }
            if (in_array(9, $targetAuths, true)) {
                $pdo->rollBack();
                denyUnauthorizedAction("システム管理者はこの事業所から外せません。");
                break;
            }
            if ($targetAuths !== [$currentAuth]) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(["error" => "このユーザーの権限は別の操作で変更されています。一覧を確認してやり直してください。"]);
                break;
            }

            $stmt = $pdo->prepare("
                DELETE FROM STAFF_AUTH_TBL
                WHERE ID = :ID AND COMP_ID = :COMP_ID
            ");
            $stmt->execute([
                ":ID" => $targetUserId,
                ":COMP_ID" => $compId
            ]);
            $pdo->commit();
            echo json_encode(["status" => "removeOfficeUser"]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
        break;

    // -------------------------
    // 管理画面：事業所情報の取得
    // -------------------------
    case "getOfficeInfo":
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        if (
            !is_string($compId)
            || $compId === ""
            || !userHasAuthority($pdo, $lineId, [5, 9], $compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        $stmt = $pdo->prepare("
            SELECT COMP_ID, COMP_NAME, PHONE, ADDRESS1, ADDRESS2, ADDRESS3
            FROM SISETU_TBL
            WHERE COMP_ID = :COMP_ID
            LIMIT 1
        ");
        $stmt->execute([":COMP_ID" => $compId]);
        $office = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$office) {
            http_response_code(404);
            echo json_encode(["error" => "事業所が見つかりません。"]);
            break;
        }
        echo json_encode($office, JSON_INVALID_UTF8_SUBSTITUTE);
        break;

    // -------------------------
    // 管理画面：事業所情報の更新
    // 過去の募集に保存された事業所名（REQ_TBL.COMP_NAME）は当時のまま残す。
    // -------------------------
    case "updateOfficeInfo":
        $apiStage = "事業所情報の更新";
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        if (
            !is_string($compId)
            || $compId === ""
            || !userHasAuthority($pdo, $lineId, [5, 9], $compId)
        ) {
            denyUnauthorizedAction();
            break;
        }

        $fields = [];
        foreach (["CompName", "Phone", "Address1", "Address2", "Address3"] as $key) {
            $value = $_POST[$key] ?? "";
            if (!is_string($value)) {
                $value = "";
            }
            $fields[$key] = trim(preg_replace('/\s+/u', ' ', $value) ?? "");
        }
        $errors = [];
        if ($fields["CompName"] === "") {
            $errors[] = "事業所名を入力してください。";
        } elseif (mb_strlen($fields["CompName"]) > 100) {
            $errors[] = "事業所名は100文字以内で入力してください。";
        }
        // 全角の数字・記号は半角にそろえる。既存データの書式（括弧など）は保存できるようにする。
        $fields["Phone"] = mb_convert_kana($fields["Phone"], "a");
        if ($fields["Phone"] !== "" && !preg_match('/\A[0-9()+\- ]{1,20}\z/', $fields["Phone"])) {
            $errors[] = "電話番号は数字とハイフンで20文字以内で入力してください。";
        }
        foreach (["Address1" => "住所1", "Address2" => "住所2", "Address3" => "住所3"] as $key => $label) {
            if (mb_strlen($fields[$key]) > 100) {
                $errors[] = "{$label}は100文字以内で入力してください。";
            }
        }
        if ($errors !== []) {
            http_response_code(400);
            echo json_encode(["error" => implode("\n", $errors)]);
            break;
        }

        $stmt = $pdo->prepare("
            UPDATE SISETU_TBL SET
            COMP_NAME = :COMP_NAME,
            PHONE = :PHONE,
            ADDRESS1 = :ADDRESS1,
            ADDRESS2 = :ADDRESS2,
            ADDRESS3 = :ADDRESS3
            WHERE COMP_ID = :COMP_ID
        ");
        $stmt->execute([
            ":COMP_NAME" => $fields["CompName"],
            ":PHONE" => $fields["Phone"],
            ":ADDRESS1" => $fields["Address1"],
            ":ADDRESS2" => $fields["Address2"],
            ":ADDRESS3" => $fields["Address3"],
            ":COMP_ID" => $compId
        ]);
        echo json_encode(["status" => "updateOfficeInfo"]);
        break;

    // -------------------------
    // マイページ：自分の登録情報（氏名・メールアドレス・電話番号）の変更
    // 過去の募集・応募に保存された担当者名は当時のまま残す。
    // -------------------------
    case "updateMyProfile":
        $apiStage = "登録情報の変更";
        $lineId = $_POST["LineID"] ?? "";
        $profile = validateMyProfileInput($_POST);
        if ($profile["errors"] !== []) {
            http_response_code(400);
            echo json_encode(["error" => implode("\n", $profile["errors"])]);
            break;
        }

        $stmt = $pdo->prepare("
            UPDATE USER_TBL SET
            NAME = :NAME,
            MAIL = :MAIL,
            PHONE = :PHONE,
            UPDATE_AT = :UPDATE_AT,
            UPDATE_BY = :UPDATE_BY
            WHERE LINE_ID = :LINE_ID
        ");
        $stmt->execute([
            ":NAME" => $profile["name"],
            ":MAIL" => $profile["email"],
            ":PHONE" => $profile["phone"],
            ":UPDATE_AT" => $now,
            ":UPDATE_BY" => $lineId,
            ":LINE_ID" => $lineId
        ]);
        // 変更がない場合も0件になるため、ユーザーの存在は別に確認する。
        if ($stmt->rowCount() === 0) {
            $exists = $pdo->prepare("SELECT 1 FROM USER_TBL WHERE LINE_ID = :LINE_ID LIMIT 1");
            $exists->execute([":LINE_ID" => $lineId]);
            if (!$exists->fetchColumn()) {
                http_response_code(404);
                echo json_encode(["error" => "ユーザー情報が見つかりません。"]);
                break;
            }
        }
        echo json_encode(["status" => "updateMyProfile"]);
        break;

    // -------------------------
    // マイページ：自分のパスワードの変更（現在のパスワードの確認が必要）
    // -------------------------
    case "changeMyPassword":
        $apiStage = "パスワードの変更";
        $lineId = $_POST["LineID"] ?? "";
        $currentPassword = $_POST["CurrentPassword"] ?? "";
        $newPassword = $_POST["NewPassword"] ?? "";
        if (!is_string($currentPassword) || $currentPassword === "") {
            http_response_code(400);
            echo json_encode(["error" => "現在のパスワードを入力してください。"]);
            break;
        }
        $passwordErrors = validateNewPassword($newPassword);
        if ($passwordErrors !== []) {
            http_response_code(400);
            echo json_encode(["error" => implode("\n", $passwordErrors)]);
            break;
        }
        if (hash_equals($currentPassword, $newPassword)) {
            http_response_code(400);
            echo json_encode(["error" => "新しいパスワードは、現在のパスワードと違うものにしてください。"]);
            break;
        }

        try {
            $pdo->beginTransaction();
            $stmt = $pdo->prepare("
                SELECT PASSWORD
                FROM USER_TBL
                WHERE LINE_ID = :LINE_ID
                LIMIT 1
                FOR UPDATE
            ");
            $stmt->execute([":LINE_ID" => $lineId]);
            $storedHash = $stmt->fetchColumn();
            if ($storedHash === false) {
                $pdo->rollBack();
                http_response_code(404);
                echo json_encode(["error" => "ユーザー情報が見つかりません。"]);
                break;
            }
            if (!is_string($storedHash) || $storedHash === "") {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(["error" => "パスワードが登録されていないため変更できません。管理者に問い合わせてください。"]);
                break;
            }
            if (!password_verify($currentPassword, $storedHash)) {
                $pdo->rollBack();
                http_response_code(400);
                echo json_encode(["error" => "現在のパスワードが正しくありません。"]);
                break;
            }

            $stmt = $pdo->prepare("
                UPDATE USER_TBL SET
                PASSWORD = :PASSWORD,
                UPDATE_AT = :UPDATE_AT,
                UPDATE_BY = :UPDATE_BY
                WHERE LINE_ID = :LINE_ID
            ");
            $stmt->execute([
                ":PASSWORD" => hashEmployPassword($newPassword),
                ":UPDATE_AT" => $now,
                ":UPDATE_BY" => $lineId,
                ":LINE_ID" => $lineId
            ]);
            $pdo->commit();
            echo json_encode(["status" => "changeMyPassword"]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
        break;

    // -------------------------
    // 管理画面：ユーザーのパスワードをリセットする
    // 仮パスワードをサーバーで作って保存し、管理者に一度だけ返す（再表示はできない）。
    // 本人はマイページで、仮パスワードを「現在のパスワード」にして変更する。
    // -------------------------
    case "resetUserPassword":
        $apiStage = "パスワードのリセット";
        $lineId = $_POST["LineID"] ?? "";
        $compId = $_POST["CompId"] ?? "";
        $targetUserId = $_POST["TargetUserId"] ?? "";
        if (
            !is_string($compId)
            || $compId === ""
            || !is_string($targetUserId)
            || $targetUserId === ""
        ) {
            http_response_code(400);
            echo json_encode(["error" => "リセットする内容が正しくありません。"]);
            break;
        }

        try {
            $pdo->beginTransaction();

            // 権限変更・所属の解除と同じく、操作者と対象者の所属をロックしてから確認する。
            $stmt = $pdo->prepare("
                SELECT SA.ID, SA.COMP_ID, SA.AUTH, U.LINE_ID
                FROM STAFF_AUTH_TBL SA
                INNER JOIN USER_TBL U
                    ON U.ID = SA.ID
                WHERE U.LINE_ID = :LineID OR SA.ID = :TargetUserId
                ORDER BY SA.ID, SA.COMP_ID
                FOR UPDATE
            ");
            $stmt->execute([
                ":LineID" => $lineId,
                ":TargetUserId" => $targetUserId
            ]);

            $isManager = false;
            $targetInOffice = false;
            $targetIsSelf = false;
            $targetIsSystemAdmin = false;
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                $isSelf = (string)$row["LINE_ID"] === $lineId;
                $isTargetOffice = (string)$row["COMP_ID"] === $compId;
                $auth = (int)$row["AUTH"];
                if ($isSelf && ($auth === 9 || ($auth === 5 && $isTargetOffice))) {
                    $isManager = true;
                }
                if ((string)$row["ID"] === $targetUserId) {
                    $targetInOffice = $targetInOffice || $isTargetOffice;
                    $targetIsSelf = $targetIsSelf || $isSelf;
                    // 兼務先も含め、どこかでシステム管理者ならリセットさせない。
                    $targetIsSystemAdmin = $targetIsSystemAdmin || $auth === 9;
                }
            }

            if (!$isManager) {
                $pdo->rollBack();
                denyUnauthorizedAction();
                break;
            }
            if (!$targetInOffice) {
                $pdo->rollBack();
                http_response_code(404);
                echo json_encode(["error" => "この事業所に対象のユーザーが見つかりません。"]);
                break;
            }
            if ($targetIsSelf) {
                $pdo->rollBack();
                denyUnauthorizedAction("自分のパスワードはマイページで変更してください。");
                break;
            }
            if ($targetIsSystemAdmin) {
                $pdo->rollBack();
                denyUnauthorizedAction("システム管理者のパスワードはリセットできません。");
                break;
            }

            $temporaryPassword = generateTemporaryPassword();
            $stmt = $pdo->prepare("
                UPDATE USER_TBL SET
                PASSWORD = :PASSWORD,
                UPDATE_AT = :UPDATE_AT,
                UPDATE_BY = :UPDATE_BY
                WHERE ID = :ID
            ");
            $stmt->execute([
                ":PASSWORD" => hashEmployPassword($temporaryPassword),
                ":UPDATE_AT" => $now,
                ":UPDATE_BY" => $lineId,
                ":ID" => $targetUserId
            ]);
            $pdo->commit();
            echo json_encode([
                "status" => "resetUserPassword",
                "temporaryPassword" => $temporaryPassword
            ]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
        break;

    // -------------------------
    // 募集内容の修正
    // 修正できるのは受付中（終了・キャンセル前）の募集だけ。
    // 修正できる人は募集のキャンセルと同じ（作成者本人、またはシステム管理者）。
    // 事業所は変更できない。修正しても募集の通知は再送しない。
    // -------------------------
    case "BosyuuSyuusei":
        $apiStage = "募集内容の修正";
        $lineId = $_POST["LineID"] ?? "";
        $recruitmentId = $_POST["recruitmentID"] ?? "";
        if (!is_string($recruitmentId) || !preg_match('/\A[0-9]+\z/', $recruitmentId)) {
            http_response_code(400);
            echo json_encode(["error" => "修正する募集が正しくありません。"]);
            break;
        }

        $recruitment = validateRecruitmentInput($_POST);
        if ($recruitment["errors"] !== []) {
            http_response_code(400);
            echo json_encode(["error" => implode("\n", $recruitment["errors"])]);
            break;
        }

        try {
            $pdo->beginTransaction();
            // 承認・キャンセルと同時に行われても、終了した募集を書き換えないようロックして確認する。
            $stmt = $pdo->prepare("
                SELECT COMP_ID, CREATE_BY, FLAG, DELETE_FLAG
                FROM REQ_TBL
                WHERE REQ_ID = :REQ_ID
                FOR UPDATE
            ");
            $stmt->execute([":REQ_ID" => $recruitmentId]);
            $current = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$current) {
                $pdo->rollBack();
                http_response_code(404);
                echo json_encode(["error" => "募集が見つかりません。"]);
                break;
            }

            $isSystemAdmin = userHasAuthority($pdo, $lineId, [9]);
            if (
                !userHasAuthority($pdo, $lineId, [2, 5, 9], (string)$current["COMP_ID"])
                || (!$isSystemAdmin && (string)$current["CREATE_BY"] !== $lineId)
            ) {
                $pdo->rollBack();
                denyUnauthorizedAction("この募集を修正する権限がありません。");
                break;
            }
            if ((int)$current["FLAG"] !== 0 || (int)$current["DELETE_FLAG"] !== 0) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(["error" => "この募集はすでに終了またはキャンセルされているため、修正できません。"]);
                break;
            }

            $stmt = $pdo->prepare("
                UPDATE REQ_TBL SET
                NAME = :NAME,
                USER_NAME = :USER_NAME,
                CARE_LEVEL = :CARE_LEVEL,
                SEX = :SEX,
                AGE = :AGE,
                START = :START,
                REMARK = :REMARK,
                COMMENT = :COMMENT,
                UPDATE_AT = :UPDATE_AT,
                UPDATE_BY = :UPDATE_BY
                WHERE REQ_ID = :REQ_ID
            ");
            $stmt->execute([
                ":NAME" => $recruitment["managerName"],
                ":USER_NAME" => $recruitment["userName"],
                ":CARE_LEVEL" => $recruitment["careLevel"],
                ":SEX" => $recruitment["gender"],
                ":AGE" => $recruitment["age"],
                ":START" => $recruitment["startDate"],
                ":REMARK" => $recruitment["freeText"],
                ":COMMENT" => $recruitment["comment"],
                ":UPDATE_AT" => $now,
                ":UPDATE_BY" => $lineId,
                ":REQ_ID" => $recruitmentId
            ]);
            $pdo->commit();
            echo json_encode(["status" => "BosyuuSyuusei"]);
        } catch (Throwable $error) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $error;
        }
        break;

}
