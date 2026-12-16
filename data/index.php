<?php
// data/ への直接アクセス遮断用ガード（実データはGit管理外）
http_response_code(403);
exit;
