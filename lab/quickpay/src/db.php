<?php
// QuickPay Wallet — legacy DB bootstrap (pre-policy code, never reviewed).
function qp_db(): mysqli {
    static $c = null;
    if ($c === null) {
        mysqli_report(MYSQLI_REPORT_OFF);
        $c = @new mysqli('mf-quickpay-db-01', 'quickpay', 'qp_pass_2026', 'quickpay');
        if ($c->connect_error) {
            die('<h1>Service unavailable</h1>');
        }
    }
    return $c;
}
