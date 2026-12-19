<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('port_activity')) {
            Schema::create('port_activity', function (Blueprint $table): void {
                $table->unsignedInteger('port_id')->primary();
                $table->unsignedInteger('device_id')->index();
                $table->string('last_oper_status', 16)->default('down');
                $table->unsignedInteger('first_seen_at')->index();
                $table->unsignedInteger('last_up_at')->nullable()->index();
                $table->unsignedInteger('last_traffic_at')->nullable()->index();
                $table->unsignedInteger('state_changes')->default(0);
                $table->unsignedInteger('updated_at');
                $table->index('updated_at', 'port_activity_updated_at_index');
            });
        }

        if (! Schema::hasTable('mac_port_history')) {
            Schema::create('mac_port_history', function (Blueprint $table): void {
                $table->bigIncrements('id');
                $table->unsignedInteger('device_id');
                $table->unsignedInteger('port_id');
                $table->string('mac_address', 17);
                $table->unsignedInteger('vlan_id')->default(0);
                $table->unsignedInteger('first_seen_at');
                $table->unsignedInteger('last_seen_at')->index();
                $table->boolean('active')->default(true);

                $table->index(['device_id', 'active']);
                $table->index(['mac_address', 'active']);
                $table->index(['port_id', 'active']);
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('mac_port_history');
        Schema::dropIfExists('port_activity');
    }
};
