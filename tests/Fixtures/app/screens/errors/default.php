<h1><?= $status ?></h1><b><?= $auth->check() ? 'member' : 'guest' ?></b><?= $raw($csrf->field()) ?>
