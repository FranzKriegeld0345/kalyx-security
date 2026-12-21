<form method="post"><?= $raw($csrf->field()) ?><b><?= $auth->check() ? 'member' : 'guest' ?></b></form>
