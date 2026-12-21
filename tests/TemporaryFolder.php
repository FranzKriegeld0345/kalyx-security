<?php

declare(strict_types=1);

namespace Kalyx\Security\Tests;

/**
 * A fresh folder per test, removed afterwards.
 */
trait TemporaryFolder
{
    private string $folder;

    private function makeFolder(?string $copyOf = null): void
    {
        $this->folder = str_replace('\\', '/', sys_get_temp_dir()) . '/kalyx-security-' . bin2hex(random_bytes(4));
        mkdir($this->folder);

        if ($copyOf === null) {
            return;
        }

        foreach (self::files($copyOf, \RecursiveIteratorIterator::SELF_FIRST) as $file) {
            $target = $this->folder . substr($file->getPathname(), strlen($copyOf));
            $file->isDir() ? mkdir($target) : copy($file->getPathname(), $target);
        }
    }

    private function removeFolder(): void
    {
        foreach (self::files($this->folder, \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }

        rmdir($this->folder);
    }

    /**
     * @param \RecursiveIteratorIterator::SELF_FIRST|\RecursiveIteratorIterator::CHILD_FIRST $order
     * @return iterable<\SplFileInfo>
     */
    private static function files(string $folder, int $order): iterable
    {
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($folder, \FilesystemIterator::SKIP_DOTS), $order) as $file) {
            if ($file instanceof \SplFileInfo) {
                yield $file;
            }
        }
    }
}
