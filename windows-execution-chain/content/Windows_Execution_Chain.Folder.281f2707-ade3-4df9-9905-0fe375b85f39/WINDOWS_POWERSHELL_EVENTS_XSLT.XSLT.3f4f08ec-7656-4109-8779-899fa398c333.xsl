<?xml version="1.0" encoding="UTF-8"?>
<!--
  Normalising XSLT for Fluent-Bit-shipped Windows PowerShell Operational events:
  XSL/json -> event-logging:3, with Plan B process-ancestry lookup.

  Consumed by: WINDOWS-POWERSHELL-EVENTS-PIPELINE (source_format: json).

  Event IDs:
    4104 — Script Block Logging → Process Execute + ScriptBlock* Data bags
            + ExecutionContext classification via proctree Plan B lookup.

  House taxonomy: files/windows/TAXONOMY.md
  Lookup: stroom:lookup('proctree', host|pid, eventTime) requires a
  pipelineReference with type PlanB pointing at the proctree PlanBDoc
  (7.12.6 TEMPORARY INTEGRATION).

  Pipeline filter priority: proctree state_loader (and 4688 translation) must
  run BEFORE this pipeline so the lookup hits.

  Stroom runs Saxon (XSLT 2.0).
-->
<xsl:stylesheet
    version="2.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns="event-logging:3"
    xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:stroom="stroom"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xpath-default-namespace="http://www.w3.org/2013/XSL/json"
    exclude-result-prefixes="xs stroom">

  <xsl:variable name="ipv4" as="xs:string"
                select="'^(25[0-5]|2[0-4]\d|[01]?\d?\d)(\.(25[0-5]|2[0-4]\d|[01]?\d?\d)){3}$'"/>
  <xsl:variable name="scriptBlockIds" as="xs:string*" select="('4104')"/>
  <xsl:variable name="proctreeMap" select="'proctree'"/>
  <!-- Max ancestry hops for sequential lookups (cycle/depth guard). -->
  <xsl:variable name="maxAncestryDepth" select="8" as="xs:integer"/>

  <xsl:template match="/map">
    <Events
        xsi:schemaLocation="event-logging:3 file://event-logging-v3.4.2.xsd"
        Version="3.4.2">
      <xsl:apply-templates select="if (map) then map else ." mode="record"/>
    </Events>
  </xsl:template>

  <xsl:template match="map" mode="record">
    <xsl:variable name="eventId"
                  select="normalize-space((*[@key='EventID'], *[@key='event_id'],
                                           *[@key='Id'])[1])"/>
    <xsl:variable name="host"
                  select="normalize-space((*[@key='host'], *[@key='Computer'],
                                           *[@key='ComputerName'])[1])"/>
    <xsl:variable name="ip" select="normalize-space(*[@key='host_ip'])"/>
    <xsl:variable name="message"
                  select="string((*[@key='message'], *[@key='Message'])[1])"/>
    <xsl:variable name="channel"
                  select="normalize-space((*[@key='Channel'], *[@key='channel'])[1])"/>
    <xsl:variable name="provider"
                  select="normalize-space((*[@key='ProviderName'], *[@key='SourceName'])[1])"/>
    <xsl:variable name="winPid"
                  select="normalize-space((*[@key='ProcessId'], *[@key='ExecutionProcessID'],
                                           *[@key='ProcessID'])[1])"/>
    <xsl:variable name="scriptText"
                  select="string((*[@key='ScriptBlockText'], *[@key='script_block_text'])[1])"/>
    <xsl:variable name="scriptId"
                  select="normalize-space((*[@key='ScriptBlockId'], *[@key='script_block_id'])[1])"/>
    <xsl:variable name="msgNum"
                  select="normalize-space((*[@key='MessageNumber'], *[@key='message_number'])[1])"/>
    <xsl:variable name="msgTotal"
                  select="normalize-space((*[@key='MessageTotal'], *[@key='message_total'])[1])"/>
    <xsl:variable name="eventTime">
      <xsl:call-template name="event-time">
        <xsl:with-param name="value" select="normalize-space(*[@key='timestamp'])"/>
      </xsl:call-template>
    </xsl:variable>
    <xsl:variable name="pidDec">
      <xsl:call-template name="pid-decimal">
        <xsl:with-param name="value" select="$winPid"/>
      </xsl:call-template>
    </xsl:variable>

    <!-- Plan B ancestry: host|pid → ParentCommand|ParentProcessId -->
    <xsl:variable name="lookupKey"
                  select="if ($host != '' and $pidDec != '')
                          then concat($host, '|', $pidDec) else ''"/>
    <xsl:variable name="parentRaw" as="xs:string"
                  select="if ($lookupKey != '' and $eventTime != '')
                          then string(stroom:lookup($proctreeMap, $lookupKey, $eventTime, true()))
                          else ''"/>
    <xsl:variable name="parentCommand"
                  select="if (contains($parentRaw, '|'))
                          then substring-before($parentRaw, '|')
                          else $parentRaw"/>
    <xsl:variable name="parentPid"
                  select="if (contains($parentRaw, '|'))
                          then substring-after($parentRaw, '|')
                          else ''"/>
    <xsl:variable name="execContext">
      <xsl:call-template name="classify-context">
        <xsl:with-param name="parentCmd" select="$parentCommand"/>
        <xsl:with-param name="hasParent" select="$parentRaw != ''"/>
      </xsl:call-template>
    </xsl:variable>

    <Event>
      <EventTime>
        <TimeCreated>
          <xsl:value-of select="if ($eventTime != '') then $eventTime else stroom:current-time()"/>
        </TimeCreated>
      </EventTime>

      <EventSource>
        <System>
          <Name>
            <xsl:value-of select="(stroom:meta('System')[. != ''], $host[. != ''], 'unknown')[1]"/>
          </Name>
          <Environment>
            <xsl:value-of select="(normalize-space(*[@key='environment'])[. != ''],
                                   stroom:meta('Environment')[. != ''], 'unknown')[1]"/>
          </Environment>
        </System>
        <Generator>
          <xsl:value-of select="($provider[. != ''], $channel[. != ''], 'windows-powershell')[1]"/>
        </Generator>
        <Device>
          <xsl:if test="$host != ''">
            <HostName><xsl:value-of select="$host"/></HostName>
          </xsl:if>
          <xsl:if test="matches($ip, $ipv4)">
            <IPAddress><xsl:value-of select="$ip"/></IPAddress>
          </xsl:if>
        </Device>
      </EventSource>

      <EventDetail>
        <TypeId>
          <xsl:value-of select="concat('WindowsPowerShell-', ($eventId[. != ''], 'Unknown')[1])"/>
        </TypeId>
        <xsl:if test="$message != ''">
          <Description><xsl:value-of select="$message"/></Description>
        </xsl:if>
        <xsl:choose>
          <xsl:when test="$eventId = $scriptBlockIds">
            <Process>
              <Action>Execute</Action>
              <Type>Application</Type>
              <Command>powershell.exe</Command>
              <xsl:if test="$scriptText != ''">
                <Arguments><xsl:value-of select="substring($scriptText, 1, 512)"/></Arguments>
              </xsl:if>
            </Process>
          </xsl:when>
          <xsl:otherwise>
            <Unknown>
              <xsl:call-template name="named-data">
                <xsl:with-param name="name" select="'Level'"/>
                <xsl:with-param name="value" select="normalize-space(*[@key='Level'])"/>
              </xsl:call-template>
            </Unknown>
          </xsl:otherwise>
        </xsl:choose>
      </EventDetail>

      <Data Name="Feed" Value="{stroom:feed-name()}"/>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'WindowsEventId'"/>
        <xsl:with-param name="value" select="$eventId"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Channel'"/>
        <xsl:with-param name="value" select="$channel"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Provider'"/>
        <xsl:with-param name="value" select="$provider"/>
      </xsl:call-template>
      <xsl:if test="$pidDec != ''">
        <Data Name="ProcessId" Value="{$pidDec}"/>
        <Data Name="pid" Value="{$pidDec}"/>
      </xsl:if>

      <!-- 4104 script bags (TAXONOMY). -->
      <xsl:if test="$eventId = $scriptBlockIds">
        <xsl:if test="$scriptText != ''">
          <Data Name="ScriptBlockText" Value="{$scriptText}"/>
        </xsl:if>
        <xsl:call-template name="named-data">
          <xsl:with-param name="name" select="'ScriptBlockId'"/>
          <xsl:with-param name="value" select="$scriptId"/>
        </xsl:call-template>
        <xsl:call-template name="named-data">
          <xsl:with-param name="name" select="'MessageNumber'"/>
          <xsl:with-param name="value" select="$msgNum"/>
        </xsl:call-template>
        <xsl:call-template name="named-data">
          <xsl:with-param name="name" select="'MessageTotal'"/>
          <xsl:with-param name="value" select="$msgTotal"/>
        </xsl:call-template>
      </xsl:if>

      <!-- Ancestry + classification (always emit ExecutionContext, incl. unknown). -->
      <xsl:if test="$parentCommand != '' and $parentCommand != 'unknown'">
        <Data Name="ParentCommand" Value="{$parentCommand}"/>
      </xsl:if>
      <xsl:if test="$parentPid != '' and $parentPid != '0'">
        <Data Name="ParentProcessId" Value="{$parentPid}"/>
      </xsl:if>
      <Data Name="ExecutionContext" Value="{$execContext}"/>
      <xsl:if test="$parentCommand != '' and $parentCommand != 'unknown'">
        <Data Name="ExecutionInitiator" Value="{$parentCommand}"/>
      </xsl:if>
      <Data Name="ExecutionMechanism" Value="{$execContext}"/>

      <!-- Optional deeper ancestry walk (depth + cycle guards). Emits
           AncestryChain as host|pid hops for diagnostics; not a TAXONOMY
           required field. -->
      <xsl:if test="$lookupKey != '' and $parentPid != '' and $parentPid != '0'">
        <xsl:variable name="chain">
          <xsl:call-template name="walk-ancestry">
            <xsl:with-param name="host" select="$host"/>
            <xsl:with-param name="pid" select="$parentPid"/>
            <xsl:with-param name="eventTime" select="$eventTime"/>
            <xsl:with-param name="depth" select="1"/>
            <xsl:with-param name="seen" select="concat('|', $lookupKey, '|')"/>
            <xsl:with-param name="acc" select="concat($parentCommand, '(', $parentPid, ')')"/>
          </xsl:call-template>
        </xsl:variable>
        <xsl:if test="normalize-space($chain) != ''">
          <Data Name="AncestryChain" Value="{normalize-space($chain)}"/>
        </xsl:if>
      </xsl:if>

      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Tenant'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='tenant'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'Zone'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='zone'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'OperatingSystem'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='operating_system'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'SourceType'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='source_type'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'SourcePath'"/>
        <xsl:with-param name="value" select="normalize-space(*[@key='source_path'])"/>
      </xsl:call-template>
      <xsl:call-template name="named-data">
        <xsl:with-param name="name" select="'HostIP'"/>
        <xsl:with-param name="value" select="$ip"/>
      </xsl:call-template>
    </Event>
  </xsl:template>

  <xsl:template name="classify-context">
    <xsl:param name="parentCmd"/>
    <xsl:param name="hasParent" as="xs:boolean"/>
    <xsl:variable name="cmd" select="lower-case(normalize-space($parentCmd))"/>
    <xsl:choose>
      <xsl:when test="not($hasParent) or $cmd = '' or $cmd = 'unknown'">unknown</xsl:when>
      <xsl:when test="$cmd = 'explorer.exe' or $cmd = 'userinit.exe'">interactive_user</xsl:when>
      <xsl:when test="$cmd = 'gpscript.exe'">group_policy</xsl:when>
      <xsl:when test="$cmd = 'taskeng.exe' or $cmd = 'taskhostw.exe'">scheduled_task</xsl:when>
      <xsl:when test="$cmd = 'wsmprovhost.exe'">remote_winrm</xsl:when>
      <xsl:when test="$cmd = 'wmiprvse.exe'">wmi</xsl:when>
      <xsl:when test="$cmd = 'services.exe'">service</xsl:when>
      <!-- svchost alone is ambiguous; M2 uses TaskScheduler feed for scheduled_task. -->
      <xsl:when test="$cmd = 'svchost.exe'">scheduled_task</xsl:when>
      <xsl:otherwise>unknown</xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="walk-ancestry">
    <xsl:param name="host"/>
    <xsl:param name="pid"/>
    <xsl:param name="eventTime"/>
    <xsl:param name="depth" as="xs:integer"/>
    <xsl:param name="seen"/>
    <xsl:param name="acc"/>
    <xsl:choose>
      <xsl:when test="$depth ge $maxAncestryDepth">
        <xsl:value-of select="$acc"/>
      </xsl:when>
      <xsl:when test="$pid = '' or $pid = '0'">
        <xsl:value-of select="$acc"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:variable name="key" select="concat($host, '|', $pid)"/>
        <xsl:choose>
          <xsl:when test="contains($seen, concat('|', $key, '|'))">
            <!-- PID-reuse / cycle guard. -->
            <xsl:value-of select="concat($acc, ' -> CYCLE')"/>
          </xsl:when>
          <xsl:otherwise>
            <xsl:variable name="raw"
                          select="string(stroom:lookup($proctreeMap, $key, $eventTime, true()))"/>
            <xsl:choose>
              <xsl:when test="$raw = ''">
                <xsl:value-of select="$acc"/>
              </xsl:when>
              <xsl:otherwise>
                <xsl:variable name="cmd"
                              select="if (contains($raw, '|'))
                                      then substring-before($raw, '|') else $raw"/>
                <xsl:variable name="ppid"
                              select="if (contains($raw, '|'))
                                      then substring-after($raw, '|') else ''"/>
                <xsl:call-template name="walk-ancestry">
                  <xsl:with-param name="host" select="$host"/>
                  <xsl:with-param name="pid" select="$ppid"/>
                  <xsl:with-param name="eventTime" select="$eventTime"/>
                  <xsl:with-param name="depth" select="$depth + 1"/>
                  <xsl:with-param name="seen" select="concat($seen, $key, '|')"/>
                  <xsl:with-param name="acc"
                                  select="concat($acc, ' -> ', $cmd, '(', $ppid, ')')"/>
                </xsl:call-template>
              </xsl:otherwise>
            </xsl:choose>
          </xsl:otherwise>
        </xsl:choose>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="pid-decimal">
    <xsl:param name="value"/>
    <xsl:variable name="v" select="normalize-space($value)"/>
    <xsl:choose>
      <xsl:when test="$v = '' or $v = '-' or $v = '0x0' or $v = '0'"/>
      <xsl:when test="matches($v, '^0[xX][0-9A-Fa-f]+$')">
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="upper-case(substring($v, 3))"/>
          <xsl:with-param name="acc" select="0"/>
        </xsl:call-template>
      </xsl:when>
      <xsl:when test="matches($v, '^\d+$')">
        <xsl:value-of select="$v"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="$v"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="hex-to-dec">
    <xsl:param name="hex"/>
    <xsl:param name="acc" select="0"/>
    <xsl:choose>
      <xsl:when test="$hex = ''">
        <xsl:value-of select="$acc"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:variable name="ch" select="substring($hex, 1, 1)"/>
        <xsl:variable name="digits" select="'0123456789ABCDEF'"/>
        <xsl:variable name="n" select="string-length(substring-before($digits, $ch))"/>
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="substring($hex, 2)"/>
          <xsl:with-param name="acc" select="$acc * 16 + $n"/>
        </xsl:call-template>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="named-data">
    <xsl:param name="name"/>
    <xsl:param name="value"/>
    <xsl:if test="$value != ''">
      <Data Name="{$name}" Value="{$value}"/>
    </xsl:if>
  </xsl:template>

  <xsl:template name="event-time">
    <xsl:param name="value"/>
    <xsl:variable name="iso" select="replace($value, '^(\d{4}-\d{2}-\d{2}) ', '$1T')"/>
    <xsl:choose>
      <xsl:when test="matches($iso, '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')">
        <xsl:variable name="frac"
                      select="replace($iso,
                                      '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.(\d+))?.*$',
                                      '$2')"/>
        <xsl:value-of select="concat(substring($iso, 1, 19), '.',
                                     substring(concat($frac, '000'), 1, 3), 'Z')"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="stroom:current-time()"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

</xsl:stylesheet>
