module Api
  module V1
    class ThreatIntelligenceController < ApplicationController
      before_action :authenticate_user!
      before_action :set_chain_id

      # GET /api/v1/threat_intelligence/risk_score
      def risk_score
        address = params[:address]
        
        unless address.present?
          return render json: { error: 'Address parameter is required' }, status: :bad_request
        end

        risk_score = ThreatIntelligenceService.calculate_risk_score(
          address: address,
          chain_id: @chain_id
        )

        render json: {
          address: address,
          chain_id: @chain_id,
          risk_score: risk_score.score,
          confidence: risk_score.confidence,
          factors: risk_score.factors,
          last_updated: risk_score.last_updated,
          threat_level: risk_score.threat_level
        }
      end

      # POST /api/v1/threat_intelligence/analyze
      def analyze_transaction
        transaction_data = params[:transaction]
        
        unless transaction_data.present?
          return render json: { error: 'Transaction data is required' }, status: :bad_request
        end

        analysis = TransactionAnalysisService.analyze(
          transaction: transaction_data,
          chain_id: params[:chain_id] || @chain_id,
          user_address: params[:user_address]
        )

        render json: {
          risk_score: analysis.risk_score,
          confidence: analysis.confidence,
          risk_factors: analysis.risk_factors,
          recommendations: analysis.recommendations,
          threat_level: analysis.threat_level,
          contract_analysis: analysis.contract_analysis,
          simulation_result: analysis.simulation_result
        }
      end

      # POST /api/v1/threat_intelligence/report_threat
      def report_threat
        threat_data = threat_params
        
        threat_report = ThreatReport.create!(
          reporter_address: current_user.wallet_address,
          target_address: threat_data[:address],
          chain_id: @chain_id,
          report_type: threat_data[:report_type] || 'suspicious',
          description: threat_data[:description],
          evidence: threat_data[:evidence],
          risk_score: threat_data[:risk_score]
        )

        # Trigger AI analysis
        ThreatAnalysisJob.perform_later(threat_report.id)

        render json: {
          report_id: threat_report.id,
          status: 'processing',
          message: 'Threat report submitted successfully'
        }
      end

      # GET /api/v1/threat_intelligence/malicious_addresses
      def malicious_addresses
        addresses = MaliciousAddress.where(chain_id: @chain_id)
                                  .where('confidence_score >= ?', 0.7)
                                  .order(confidence_score: :desc)
                                  .limit(100)

        render json: {
          addresses: addresses.map do |addr|
            {
              address: addr.address,
              threat_type: addr.threat_type,
              confidence_score: addr.confidence_score,
              first_seen: addr.first_seen,
              last_seen: addr.last_seen,
              report_count: addr.report_count
            }
          end
        }
      end

      # GET /api/v1/threat_intelligence/contract_analysis/:address
      def contract_analysis
        address = params[:address]
        
        analysis = ContractAnalysisService.analyze(
          address: address,
          chain_id: @chain_id
        )

        render json: {
          address: address,
          chain_id: @chain_id,
          bytecode_hash: analysis.bytecode_hash,
          functions: analysis.functions,
          external_calls: analysis.external_calls,
          storage_access: analysis.storage_access,
          suspicious_patterns: analysis.suspicious_patterns,
          verification_status: analysis.verification_status,
          risk_score: analysis.risk_score
        }
      end

      # GET /api/v1/threat_intelligence/wallet_reputation/:address
      def wallet_reputation
        address = params[:address]
        reputation = WalletReputationService.get_reputation(
          address: address,
          chain_id: @chain_id
        )

        render json: {
          address: address,
          chain_id: @chain_id,
          reputation_score: reputation.score,
          transaction_count: reputation.transaction_count,
          total_volume: reputation.total_volume,
          last_activity: reputation.last_activity,
          risk_factors: reputation.risk_factors
        }
      end

      private

      def set_chain_id
        @chain_id = params[:chain_id]&.to_i || 1 # Default to Ethereum mainnet
      end

      def threat_params
        params.require(:threat).permit(
          :address,
          :report_type,
          :description,
          :risk_score,
          evidence: {}
        )
      end
    end
  end
end
