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
    echo json_encode([
        "error" => "API処理に失敗しました。",
        "stage" => $apiStage,
        "detail" => $error->getMessage()
    ], JSON_INVALID_UTF8_SUBSTITUTE);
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
    echo json_encode(["error" => $e->getMessage()]);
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

function denyUnauthorizedAction(string $message = "この操作を行う権限がありません。"): void
{
    http_response_code(403);
    echo json_encode(["error" => $message]);
}

function lineAccessTokenMatchesUser(string $lineId): bool
{
    static $verifiedUsers = [];
    if (array_key_exists($lineId, $verifiedUsers)) {
        return $verifiedUsers[$lineId];
    }

    $accessToken = $_POST["LiffAccessToken"] ?? "";
    if ($lineId === "" || !is_string($accessToken) || $accessToken === "" || !function_exists("curl_init")) {
        return $verifiedUsers[$lineId] = false;
    }

    $request = curl_init("https://api.line.me/v2/profile");
    curl_setopt_array($request, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ["Authorization: Bearer " . $accessToken],
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 10
    ]);
    $response = curl_exec($request);
    $status = curl_getinfo($request, CURLINFO_HTTP_CODE);
    if ($response === false) {
        error_log("LINE profile verification failed: " . curl_error($request));
        curl_close($request);
        return $verifiedUsers[$lineId] = false;
    }
    curl_close($request);

    $profile = json_decode($response, true);
    return $verifiedUsers[$lineId] = (
        $status === 200
        && is_array($profile)
        && isset($profile["userId"])
        && hash_equals($lineId, (string)$profile["userId"])
    );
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
    "RES_CANCEL"
];
if (in_array($action, $lineBoundActions, true)) {
    $lineId = $_POST["LineID"] ?? "";
    if (!is_string($lineId) || !lineAccessTokenMatchesUser($lineId)) {
        http_response_code(403);
        echo json_encode(["error" => "LINEユーザーを確認できませんでした。"]);
        exit;
    }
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
        $officesJson = $_POST["Offices"] ?? "";
        $offices = is_string($officesJson) ? json_decode($officesJson, true) : null;
        if (!is_array($offices) || count($offices) === 0) {
            http_response_code(400);
            echo json_encode(["error" => "所属事業所を1件以上入力してください。"]);
            break;
        }
        $normalizedOffices = [];
        foreach ($offices as $office) {
            if (
                !is_array($office)
                || !isset($office["compId"], $office["compName"])
                || !is_string($office["compId"])
                || !is_string($office["compName"])
            ) {
                http_response_code(400);
                echo json_encode(["error" => "事業所番号と事業所名を正しく入力してください。"]);
                break 2;
            }

            $compId = trim($office["compId"]);
            $compName = trim($office["compName"]);
            if ($compId === "" || $compName === "") {
                http_response_code(400);
                echo json_encode(["error" => "事業所番号と事業所名を入力してください。"]);
                break 2;
            }
            if (in_array($compId, array_column($normalizedOffices, "compId"), true)) {
                http_response_code(400);
                echo json_encode(["error" => "同じ事業所番号を重複して登録することはできません。"]);
                break 2;
            }

            $normalizedOffices[] = [
                "compId" => $compId,
                "compName" => $compName
            ];
        }

        $inviteToken = $_POST["InviteToken"] ?? "";
        $requestedAuth = $_POST["EmployAuth"] ?? "";
        if (
            !is_string($inviteToken)
            || !preg_match('/\A[a-f0-9]{62}(?:00|02|05)\z/', $inviteToken)
            || !in_array($requestedAuth, ["0", "2", "5"], true)
            || hexdec(substr($inviteToken, -2)) !== (int)$requestedAuth
        ) {
            http_response_code(403);
            echo json_encode(["error" => "招待リンクが無効または期限切れです。"]);
            break;
        }
        $inviteAuth = hexdec(substr($inviteToken, -2));

        $password = $_POST["Password"] ?? null;
        if (!is_string($password) || $password === "") {
            http_response_code(400);
            echo json_encode(["error" => "パスワードを入力してください。"]);
            break;
        }
        try {
            $passwordHash = hashEmployPassword($password);
        } catch (InvalidArgumentException $error) {
            http_response_code(400);
            echo json_encode(["error" => $error->getMessage()]);
            break;
        } catch (RuntimeException $error) {
            http_response_code(500);
            echo json_encode(["error" => $error->getMessage()]);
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
            if ($existingUserStatement->fetchColumn() !== false) {
                $pdo->rollBack();
                http_response_code(409);
                echo json_encode(["error" => "このLINEユーザーはすでに登録されています。"]);
                break;
            }

            $stmt = $pdo->prepare("
                SELECT EXPIRES_AT, USED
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
            ) {
                $pdo->rollBack();
                http_response_code(403);
                echo json_encode(["error" => "招待リンクが無効または期限切れです。"]);
                break;
            }

            $officeStatement = $pdo->prepare("
                SELECT COMP_NAME
                FROM SISETU_TBL
                WHERE COMP_ID = :COMP_ID
                LIMIT 1
            ");
            foreach ($normalizedOffices as $office) {
                $officeStatement->execute([":COMP_ID" => $office["compId"]]);
                $registeredOfficeName = $officeStatement->fetchColumn();
                if (
                    $registeredOfficeName === false
                    || trim((string)$registeredOfficeName) !== $office["compName"]
                ) {
                    $pdo->rollBack();
                    http_response_code(400);
                    echo json_encode(["error" => "事業所番号と事業所名が登録情報と一致しません。"]);
                    break 2;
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

            $nextUserId = (int)$pdo->query("
                SELECT COALESCE(MAX(CAST(ID AS UNSIGNED)), 0) + 1
                FROM USER_TBL
                WHERE ID REGEXP '^[0-9]+$'
            ")->fetchColumn();
            $userId = (string)$nextUserId;
            $registeredAt = date("Y-m-d H:i:s");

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
                ":MAIL" => $_POST["Email"] ?? "",
                ":NAME" => $_POST["Name"] ?? "",
                ":PASSWORD" => $passwordHash,
                ":CREATE_AT" => $registeredAt,
                ":CREATE_BY" => $lineId,
                ":UPDATE_AT" => $registeredAt,
                ":UPDATE_BY" => $lineId
            ]);

            $stmt = $pdo->prepare("
                INSERT INTO STAFF_AUTH_TBL (
                    ID, COMP_ID, AUTH, SUM_SCORE, KAISUU, CANCEL,
                    CREATE_AT, CREATE_BY, UPDATE_AT, UPDATE_BY
                ) VALUES (
                    :ID, :COMP_ID, :AUTH, 0, 0, 0,
                    :CREATE_AT, :CREATE_BY, :UPDATE_AT, :UPDATE_BY
                )
            ");
            foreach ($normalizedOffices as $office) {
                $stmt->execute([
                    ":ID" => $userId,
                    ":COMP_ID" => $office["compId"],
                    ":AUTH" => $inviteAuth,
                    ":CREATE_AT" => $registeredAt,
                    ":CREATE_BY" => $lineId,
                    ":UPDATE_AT" => $registeredAt,
                    ":UPDATE_BY" => $lineId
                ]);
            }
            $pdo->commit();
            echo json_encode(["status" => "registerUser"]);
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
            SELECT REQ.*, APPLICATION.RES_ID, APPLICATION.CREATE_BY AS OUBOSYA_LINE_ID
            FROM REQ_TBL REQ
            INNER JOIN (
                SELECT REQ_ID, MIN(RES_ID) AS RES_ID, CREATE_BY
                FROM RES_TBL
                WHERE CREATE_BY = :LineID AND DELETE_FLAG = 0
                GROUP BY REQ_ID, CREATE_BY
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

}
